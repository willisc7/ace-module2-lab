/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import { type Request, type Response, type NextFunction } from 'express'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import config from 'config'

export function updateUserProfile () {
  return async (req: Request, res: Response, next: NextFunction) => {
    const loggedInUser = security.authenticatedUsers.get(req.cookies.token)

    if (!loggedInUser) {
      next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
      return
    }

    try {
      const user = await UserModel.findByPk(loggedInUser.data.id)
      if (!user) {
        next(new Error('User not found'))
        return
      }

      challengeUtils.solveIf(challenges.csrfChallenge, () => {
        const url = config.get<string>('challenges.overwriteUrlForCsrfChallenge')
        return ((req.headers.origin?.includes('://' + url.replace(/^https?:\/\//, ''))) ??
          (req.headers.referer?.includes('://' + url.replace(/^https?:\/\//, '')))) &&
          req.body.username !== user.username
      })

      // Secure Origin/Referer check to prevent CSRF
      const origin = req.headers.origin
      const referer = req.headers.referer

      if (origin) {
        try {
          const originUrl = new URL(origin)
          if (originUrl.hostname !== req.hostname) {
            next(new Error('Blocked illegal activity: CSRF attempt detected'))
            return
          }
        } catch (err) {
          next(new Error('Blocked illegal activity: Invalid origin header'))
          return
        }
      }

      if (referer) {
        try {
          const refererUrl = new URL(referer)
          if (refererUrl.hostname !== req.hostname) {
            next(new Error('Blocked illegal activity: CSRF attempt detected'))
            return
          }
        } catch (err) {
          next(new Error('Blocked illegal activity: Invalid referer header'))
          return
        }
      }

      const savedUser = await user.update({ username: req.body.username })
      const userWithStatus = utils.queryResultToJson(savedUser)
      const updatedToken = security.authorize(userWithStatus)
      security.authenticatedUsers.put(updatedToken, userWithStatus)
      res.cookie('token', updatedToken, { sameSite: 'lax' })
      res.location(process.env.BASE_PATH + '/profile')
      res.redirect(process.env.BASE_PATH + '/profile')
    } catch (error) {
      next(error)
    }
  }
}
