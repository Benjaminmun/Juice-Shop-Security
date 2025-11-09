/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'
import { UserModel } from '../models/user'
import { decode } from 'jsonwebtoken'
import * as security from '../lib/insecurity'
import rateLimit from 'express-rate-limit'

// Rate limiting to prevent user enumeration
export const userListLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 50, // limit each IP to 50 requests per windowMs
  message: {
    status: 'error',
    message: 'Too many user list requests'
  }
})

// Middleware to check admin privileges
function requireAdmin (req: Request, res: Response, next: NextFunction) {
  if (!security.isAdmin(req)) {
    return res.status(403).json({
      status: 'error',
      message: 'Admin privileges required'
    })
  }
  next()
}

// Input validation for pagination parameters
function validatePaginationParams (req: Request, res: Response, next: NextFunction) {
  const page = Math.max(1, parseInt(req.query.page as string) || 1)
  const limit = Math.min(100, Math.max(1, parseInt(req.query.limit as string) || 50))
  
  // Validate numeric values
  if (isNaN(page) || isNaN(limit)) {
    return res.status(400).json({
      status: 'error',
      message: 'Invalid pagination parameters'
    })
  }

  // Add validated parameters to request object
  req.validatedPagination = { page, limit }
  next()
}

async function retrieveUserList (req: Request, res: Response, next: NextFunction) {
  try {
    const { page, limit } = req.validatedPagination
    const offset = (page - 1) * limit

    const { count, rows: users } = await UserModel.findAndCountAll({
      limit,
      offset,
      order: [['createdAt', 'DESC']],
      attributes: { 
        exclude: ['password', 'totpSecret', 'resetToken'] // Exclude sensitive fields at query level
      }
    })

    // Filter sensitive fields from response and add computed properties
    const sanitizedUsers = users.map((user) => {
      const userToken = security.authenticatedUsers.tokenOf(user)
      let lastLoginTime: number | null = null
      
      try {
        if (userToken) {
          const parsedToken = decode(userToken, { json: true })
          // JWT iat is in seconds, convert to milliseconds
          lastLoginTime = parsedToken ? Math.floor((parsedToken.iat ?? 0) * 1000) : null
        }
      } catch (tokenError) {
        console.warn(`Invalid token for user ${user.id}:`, tokenError)
        // Continue without lastLoginTime on token error
      }

      // Return only necessary user information
      return {
        id: user.id,
        username: user.username,
        email: user.email,
        role: user.role,
        isActive: user.isActive,
        createdAt: user.createdAt,
        updatedAt: user.updatedAt,
        // Mask any remaining sensitive data (defense in depth)
        password: user.password ? '********' : undefined,
        totpSecret: user.totpSecret ? '********' : undefined,
        lastLoginTime,
        // Add profile information if available
        profileImage: user.profileImage,
        // Add computed properties
        isOnline: security.authenticatedUsers.tokenOf(user) !== undefined
      }
    })

    // Set cache headers for performance
    res.set({
      'Cache-Control': 'private, max-age=300', // 5 minutes cache for private data
      'X-Total-Count': count.toString(),
      'X-Page': page.toString(),
      'X-Page-Size': limit.toString()
    })

    res.json({
      status: 'success',
      data: sanitizedUsers,
      pagination: {
        page,
        limit,
        total: count,
        pages: Math.ceil(count / limit),
        hasNext: page < Math.ceil(count / limit),
        hasPrev: page > 1
      }
    })
  } catch (error) {
    console.error('Error retrieving user list:', error)
    next(error)
  }
}

// Type augmentation for Request object
declare global {
  namespace Express {
    interface Request {
      validatedPagination: {
        page: number
        limit: number
      }
    }
  }
}

// Export middleware chain
export default [userListLimiter, requireAdmin, validatePaginationParams, retrieveUserList]