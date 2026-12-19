"use strict";
/*
 * Copyright (c) 2014-2025 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */
var __createBinding = (this && this.__createBinding) || (Object.create ? (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    var desc = Object.getOwnPropertyDescriptor(m, k);
    if (!desc || ("get" in desc ? !m.__esModule : desc.writable || desc.configurable)) {
      desc = { enumerable: true, get: function() { return m[k]; } };
    }
    Object.defineProperty(o, k2, desc);
}) : (function(o, m, k, k2) {
    if (k2 === undefined) k2 = k;
    o[k2] = m[k];
}));
var __setModuleDefault = (this && this.__setModuleDefault) || (Object.create ? (function(o, v) {
    Object.defineProperty(o, "default", { enumerable: true, value: v });
}) : function(o, v) {
    o["default"] = v;
});
var __importStar = (this && this.__importStar) || function (mod) {
    if (mod && mod.__esModule) return mod;
    var result = {};
    if (mod != null) for (var k in mod) if (k !== "default" && Object.prototype.hasOwnProperty.call(mod, k)) __createBinding(result, mod, k);
    __setModuleDefault(result, mod);
    return result;
};
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.servePublicFiles = exports.resolvePublicFile = void 0;
const node_path_1 = __importDefault(require("node:path"));
const node_fs_1 = __importDefault(require("node:fs"));
const utils = __importStar(require("../lib/utils"));
const security = __importStar(require("../lib/insecurity"));
const datacache_1 = require("../data/datacache");
const challengeUtils = __importStar(require("../lib/challengeUtils"));
const purpleTeamEvents_1 = require("../lib/purpleTeamEvents");
function resolvePublicFile(root, file) {
    const publicRoot = node_path_1.default.resolve(root);
    const resolved = node_path_1.default.resolve(publicRoot, file);
    const relative = node_path_1.default.relative(publicRoot, resolved);
    return !relative || relative === '..' || relative.startsWith(`..${node_path_1.default.sep}`) || node_path_1.default.isAbsolute(relative)
        ? undefined
        : resolved;
}
exports.resolvePublicFile = resolvePublicFile;
function servePublicFiles() {
    return async ({ params }, res, next) => {
        const file = params.file;
        if (!file.includes('/') && !file.includes('\\')) {
            await verify(file, res, next);
        }
        else {
            await denyPath(res, next, file.includes('/') ? 'File names cannot contain forward slashes!' : 'File names cannot contain path separators!');
        }
    };
    async function verify(file, res, next) {
        if (file && (endsWithAllowlistedFileType(file) || (file === 'incident-support.kdbx'))) {
            file = security.cutOffPoisonNullByte(file);
            const root = node_path_1.default.resolve('ftp');
            const resolved = resolvePublicFile(root, file);
            if (!resolved) {
                await denyPath(res, next, 'File selection is outside the public directory!');
                return;
            }
            challengeUtils.solveIf(datacache_1.challenges.directoryListingChallenge, () => { return file.toLowerCase() === 'acquisitions.md'; });
            verifySuccessfulPoisonNullByteExploit(file);
            let publicRoot;
            let actual = resolved;
            try {
                publicRoot = await node_fs_1.default.promises.realpath(root);
                try {
                    actual = await node_fs_1.default.promises.realpath(resolved);
                }
                catch (error) {
                    if (error.code !== 'ENOENT')
                        throw error;
                }
            }
            catch (error) {
                next(error);
                return;
            }
            const canonical = resolvePublicFile(publicRoot, actual);
            if (!canonical) {
                await denyPath(res, next, 'File selection is outside the public directory!');
                return;
            }
            res.sendFile(canonical);
        }
        else {
            res.status(403);
            next(new Error('Only .md and .pdf files are allowed!'));
        }
    }
    async function denyPath(res, next, message) {
        if (await (0, purpleTeamEvents_1.reportPolicyDenial)('PT-PATH-TRAVERSAL-001')) {
            res.status(403);
            next(new Error('Policy gate blocked file access'));
            return;
        }
        res.status(403);
        next(new Error(message));
    }
    function verifySuccessfulPoisonNullByteExploit(file) {
        challengeUtils.solveIf(datacache_1.challenges.easterEggLevelOneChallenge, () => { return file.toLowerCase() === 'eastere.gg'; });
        challengeUtils.solveIf(datacache_1.challenges.forgottenDevBackupChallenge, () => { return file.toLowerCase() === 'package.json.bak'; });
        challengeUtils.solveIf(datacache_1.challenges.forgottenBackupChallenge, () => { return file.toLowerCase() === 'coupons_2013.md.bak'; });
        challengeUtils.solveIf(datacache_1.challenges.misplacedSignatureFileChallenge, () => { return file.toLowerCase() === 'suspicious_errors.yml'; });
        challengeUtils.solveIf(datacache_1.challenges.nullByteChallenge, () => {
            return datacache_1.challenges.easterEggLevelOneChallenge.solved || datacache_1.challenges.forgottenDevBackupChallenge.solved || datacache_1.challenges.forgottenBackupChallenge.solved ||
                datacache_1.challenges.misplacedSignatureFileChallenge.solved || file.toLowerCase() === 'encrypt.pyc';
        });
    }
    function endsWithAllowlistedFileType(param) {
        return utils.endsWith(param, '.md') || utils.endsWith(param, '.pdf');
    }
}
exports.servePublicFiles = servePublicFiles;
//# sourceMappingURL=fileServer.js.map