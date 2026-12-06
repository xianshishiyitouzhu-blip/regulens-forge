#!/usr/bin/env node
/**
 * Sync shared zero-dependency ESM modules from `src/` into `static/sandbox/`
 * so both Atlassian Forge Custom UI and GitHub Pages execute byte-for-byte
 * identical deterministic compliance and SHA-256 logic without a bundler.
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

export const SYNC_PAIRS = [
  ['src/core/sha256.mjs', 'static/sandbox/core/sha256.mjs'],
  ['src/core/regulations.mjs', 'static/sandbox/core/regulations.mjs'],
  ['src/core/drift.mjs', 'static/sandbox/core/drift.mjs'],
  ['src/core/engine.mjs', 'static/sandbox/core/engine.mjs'],
  ['src/data/fixtures.mjs', 'static/sandbox/data/fixtures.mjs'],
  ['static/icons/regulens-mark.svg', 'static/sandbox/regulens-mark.svg'],
];

export function syncSandbox() {
  for (const [srcRel, dstRel] of SYNC_PAIRS) {
    const srcAbs = path.join(ROOT, srcRel);
    const dstAbs = path.join(ROOT, dstRel);
    fs.mkdirSync(path.dirname(dstAbs), { recursive: true });
    fs.copyFileSync(srcAbs, dstAbs);
  }
  return SYNC_PAIRS.length;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const count = syncSandbox();
  console.log(`Synced ${count} shared module(s) into static/sandbox/.`);
}
