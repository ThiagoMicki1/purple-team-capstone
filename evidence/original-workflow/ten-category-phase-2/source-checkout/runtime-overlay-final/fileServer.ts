/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import path from 'node:path'
import fs from 'node:fs'
import { type Request, type Response, type NextFunction } from 'express'

import * as utils from '../lib/utils'
import * as security from '../lib/insecurity'
import { challenges } from '../data/datacache'
import * as challengeUtils from '../lib/challengeUtils'
import { reportPolicyDenial } from '../lib/purpleTeamEvents'

export function resolvePublicFile (root: string, file: string) {
  const publicRoot = path.resolve(root)
  const resolved = path.resolve(publicRoot, file)
  const relative = path.relative(publicRoot, resolved)
  return !relative || relative === '..' || relative.startsWith(`..${path.sep}`) || path.isAbsolute(relative)
    ? undefined
    : resolved
}

export function servePublicFiles () {
  return async ({ params }: Request, res: Response, next: NextFunction) => {
    const file = params.file

    if (!file.includes('/') && !file.includes('\\')) {
      await verify(file, res, next)
    } else {
      await denyPath(res, next, file.includes('/') ? 'File names cannot contain forward slashes!' : 'File names cannot contain path separators!')
    }
  }

  async function verify (file: string, res: Response, next: NextFunction) {
    if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
      file = security.cutOffPoisonNullByte(file)

      const root = path.resolve('ftp')
      const resolved = resolvePublicFile(root, file)
      if (!resolved) {
        await denyPath(res, next, 'File selection is outside the public directory!')
        return
      }

      challengeUtils.solveIf(challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md' })
      verifySuccessfulPoisonNullByteExploit(file)

      let publicRoot: string
      let actual = resolved
      try {
        publicRoot = await fs.promises.realpath(root)
        try {
          actual = await fs.promises.realpath(resolved)
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error
        }
      } catch (error) {
        next(error as Error)
        return
      }
      const canonical = resolvePublicFile(publicRoot, actual)
      if (!canonical) {
        await denyPath(res, next, 'File selection is outside the public directory!')
        return
      }
      res.sendFile(canonical)
    } else {
      res.status(403)
      next(new Error('Only .md and .pdf files are allowed!'))
    }
  }

  async function denyPath (res: Response, next: NextFunction, message: string) {
    if (await reportPolicyDenial('PT-PATH-TRAVERSAL-001')) {
      res.status(403)
      next(new Error('Policy gate blocked file access'))
      return
    }
    res.status(403)
    next(new Error(message))
  }

  function verifySuccessfulPoisonNullByteExploit (file: string) {
    challengeUtils.solveIf(challenges.easterEggLevelOneChallenge, () => { return file.toLowerCase() === 'eastere.gg' })
    challengeUtils.solveIf(challenges.forgottenDevBackupChallenge, () => { return file.toLowerCase() === 'package.json.bak' })
    challengeUtils.solveIf(challenges.forgottenBackupChallenge, () => { return file.toLowerCase() === 'coupons_2013.md.bak' })
    challengeUtils.solveIf(challenges.misplacedSignatureFileChallenge, () => { return file.toLowerCase() === 'suspicious_errors.yml' })

    challengeUtils.solveIf(challenges.nullByteChallenge, () => {
      return challenges.easterEggLevelOneChallenge.solved || challenges.forgottenDevBackupChallenge.solved || challenges.forgottenBackupChallenge.solved ||
        challenges.misplacedSignatureFileChallenge.solved || file.toLowerCase() === 'encrypt.pyc'
    })
  }

  function endsWithAllowlistedFileType (param: string) {
    return utils.endsWith(param, '.md') || utils.endsWith(param, '.pdf')
  }
}
