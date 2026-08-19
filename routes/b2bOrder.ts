/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import vm from 'node:vm'
import { type Request, type Response, type NextFunction } from 'express'
// @ts-expect-error FIXME due to non-existing type definitions for notevil
import { eval as safeEval } from 'notevil'

import * as challengeUtils from '../lib/challengeUtils'
import { challenges } from '../data/datacache'
import * as security from '../lib/insecurity'
import * as utils from '../lib/utils'

function isMalicious (input: string): boolean {
  // Normalize the input to catch obfuscated/concatenated bypasses.
  // We remove:
  // - all whitespace: \s
  // - quotes: ' " `
  // - string concatenation operators: +
  // - array/object delimiters and separators: [ ] { } , : .
  // - parentheses: ( )
  // - backslashes: \
  const normalized = input
    .toLowerCase()
    .replace(/[\s'"`+\[\]{},\:.\(\)\\]/g, '')

  const forbiddenWords = [
    'constructor',
    'process',
    'require',
    'import',
    'function',
    'global',
    '__proto__',
    'prototype',
    'this',
    'mainmodule',
    'exec',
    'spawn',
    'child_process',
    'object',
    'reflect',
    'proxy',
    'eval',
    'symbol',
    'string',
    'fromcharcode',
    'atob',
    'btoa',
    'buffer',
    'textdecoder',
    'textencoder'
  ]

  for (const word of forbiddenWords) {
    if (normalized.includes(word)) {
      return true
    }
  }

  // Also check original input for backslash (for unicode/hex escape sequences)
  if (input.includes('\\')) {
    return true
  }

  return false
}

export function b2bOrder () {
  return ({ body }: Request, res: Response, next: NextFunction) => {
    if (utils.isChallengeEnabled(challenges.rceChallenge) || utils.isChallengeEnabled(challenges.rceOccupyChallenge)) {
      const orderLinesData = body.orderLinesData || ''
      if (typeof orderLinesData !== 'string' || isMalicious(orderLinesData)) {
        res.status(400).json({ status: 'error', data: 'Malicious activity detected.' })
        return
      }
      try {
        const sandbox = { safeEval, orderLinesData }
        vm.createContext(sandbox)
        vm.runInContext('safeEval(orderLinesData)', sandbox, { timeout: 2000 })
        res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
      } catch (err) {
        if (utils.getErrorMessage(err).match(/Script execution timed out.*/) != null) {
          challengeUtils.solveIf(challenges.rceOccupyChallenge, () => { return true })
          res.status(503)
          next(new Error('Sorry, we are temporarily not available! Please try again later.'))
        } else {
          challengeUtils.solveIf(challenges.rceChallenge, () => { return utils.getErrorMessage(err) === 'Infinite loop detected - reached max iterations' })
          next(err)
        }
      }
    } else {
      res.json({ cid: body.cid, orderNo: uniqueOrderNumber(), paymentDue: dateTwoWeeksFromNow() })
    }
  }

  function uniqueOrderNumber () {
    return security.hash(`${(new Date()).toString()}_B2B`)
  }

  function dateTwoWeeksFromNow () {
    return new Date(new Date().getTime() + (14 * 24 * 60 * 60 * 1000)).toISOString()
  }
}
