import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import * as forgeIndex from '../src/index.js';
import { MCP_TOOLS } from '../src/mcp-server.mjs';
import { SYNC_PAIRS } from '../scripts/sync-sandbox.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function readText(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function extractSection(yaml, headerPattern, stopPattern) {
  const lines = yaml.replace(/\r\n/g, '\n').split('\n');
  let start = -1;
  for (let i = 0; i < lines.length; i += 1) {
    if (headerPattern.test(lines[i])) {
      start = i + 1;
      break;
    }
  }
  if (start === -1) return [];
  const out = [];
  for (let i = start; i < lines.length; i += 1) {
    if (stopPattern.test(lines[i])) break;
    out.push(lines[i]);
  }
  return out;
}

function extractKeys(sectionLines, indent = 4) {
  const re = new RegExp(`^ {${indent}}- key:\\s*([a-z0-9-]+)\\s*$`);
  const keys = [];
  for (const line of sectionLines) {
    const m = line.match(re);
    if (m) keys.push(m[1]);
  }
  return keys;
}

function extractListUnder(sectionLines, propName) {
  const items = [];
  let inList = false;
  let baseIndent = 0;
  const startRe = new RegExp(`^(\\s*)${propName}:\\s*$`);
  for (const line of sectionLines) {
    if (!inList) {
      const m = line.match(startRe);
      if (m) {
        inList = true;
        baseIndent = m[1].length;
      }
      continue;
    }
    if (line.trim() === '' || line.trim().startsWith('#')) continue;
    const itemRe = new RegExp(`^ {${baseIndent + 2}}-\\s*['"]?([^'"]+)['"]?\\s*$`);
    const im = line.match(itemRe);
    if (im) {
      items.push(im[1].trim());
    } else {
      const curIndent = line.length - line.trimStart().length;
      if (curIndent <= baseIndent) {
        inList = false;
        const m = line.match(startRe);
        if (m) {
          inList = true;
          baseIndent = m[1].length;
        }
      }
    }
  }
  return items;
}

test('manifest.yml satisfies @forge/manifest@13.9.1 schema and rovo:mcp length & structural rules', () => {
  const yaml = readText('manifest.yml');

  assert.match(yaml, /id:\s*ari:cloud:ecosystem::app\/[0-9a-f-]{36}/);
  assert.match(yaml, /name:\s*nodejs22\.x/);

  const appSection = extractSection(yaml, /^app:\s*$/, /^[a-z]+:\s*$/);
  assert.equal(
    /^\s{2}rovo:\s*$/m.test(appSection.join('\n')),
    false,
    'app.rovo must be omitted for @forge/manifest@13.9.1 compatibility (documented in README for Jan 5, 2027 CLI upgrade)'
  );

  const mcpSection = extractSection(yaml, /^  rovo:mcp:\s*$/, /^(?:  [a-z][a-zA-Z0-9:]*:|[a-z]+:)\s*$/);
  const mcpKeys = extractKeys(mcpSection, 4);
  assert.equal(mcpKeys.length, 1, 'Atlassian Forge allows at most one rovo:mcp module');
  const mcpName = mcpSection.join('\n').match(/^\s{6}name:\s*(.+?)\s*$/m)?.[1];
  assert.ok(mcpName && mcpName.length <= 30, `rovo:mcp name "${mcpName}" must be <= 30 chars`);
  assert.equal(/^\s{6}actions:/m.test(mcpSection.join('\n')), false, 'rovo:mcp must use tools:, not actions:');
});

test('manifest.yml actions, functions, skills, MCP tools, and resources cross-reference cleanly', () => {
  const yaml = readText('manifest.yml');
  const stopSub = /^(?:  [a-z][a-zA-Z0-9:]*:|[a-z]+:)\s*$/;

  const actionKeys = new Set(extractKeys(extractSection(yaml, /^  action:\s*$/, stopSub), 4));
  const funcSection = extractSection(yaml, /^  function:\s*$/, stopSub);
  const funcKeys = new Set(extractKeys(funcSection, 4));
  const skillSection = extractSection(yaml, /^  rovo:skill:\s*$/, stopSub);
  const skillKeys = new Set(extractKeys(skillSection, 4));
  const agentSection = extractSection(yaml, /^  rovo:agent:\s*$/, stopSub);
  const mcpSection = extractSection(yaml, /^  rovo:mcp:\s*$/, stopSub);

  assert.equal(actionKeys.size, 7);
  assert.equal(funcKeys.size, 10);
  assert.equal(skillKeys.size, 3);

  // Every function handler must export a real function in src/index.js
  for (const line of funcSection) {
    const m = line.match(/^\s{6}handler:\s*index\.([a-zA-Z0-9_]+)\s*$/);
    if (m) {
      assert.equal(typeof forgeIndex[m[1]], 'function', `Missing exported Forge handler src/index.js#${m[1]}`);
    }
  }

  // Every action & trigger function reference must exist in modules.function
  for (const ref of yaml.matchAll(/^\s+(?:function):\s*([a-z0-9-]+)\s*$/gm)) {
    assert.ok(funcKeys.has(ref[1]), `Unresolved function reference: ${ref[1]}`);
  }

  // Every rovo:agent action & skill must exist
  for (const act of extractListUnder(agentSection, 'actions')) {
    assert.ok(actionKeys.has(act), `rovo:agent references unknown action: ${act}`);
  }
  for (const sk of extractListUnder(agentSection, 'skills')) {
    assert.ok(skillKeys.has(sk), `rovo:agent references unknown skill: ${sk}`);
  }

  // Every rovo:mcp tool must exist and match standalone MCP_TOOLS 1-for-1
  const mcpTools = extractListUnder(mcpSection, 'tools');
  assert.deepEqual([...mcpTools].sort(), MCP_TOOLS.map((t) => t.name).sort());
  for (const tool of mcpTools) {
    assert.ok(actionKeys.has(tool), `rovo:mcp references unknown tool action: ${tool}`);
  }

  // Every rovo:skill dir exists with matching SKILL.md frontmatter name (<= 64 chars with planned "regulens-" tag)
  const plannedRovoTag = 'regulens';
  assert.ok(plannedRovoTag.length <= 8);
  for (const dm of skillSection.join('\n').matchAll(/^\s{8}dir:\s*(.+?)\s*$/gm)) {
    const dirRel = dm[1].trim();
    const skillMdPath = path.join(ROOT, dirRel, 'SKILL.md');
    assert.ok(fs.existsSync(skillMdPath), `Missing ${dirRel}/SKILL.md`);
    const md = fs.readFileSync(skillMdPath, 'utf8');
    const fm = md.match(/^---\r?\n([\s\S]*?)\r?\n---/);
    assert.ok(fm, `${dirRel}/SKILL.md missing YAML frontmatter`);
    const nameMatch = fm[1].match(/^name:\s*([a-z0-9-]+)\s*$/m);
    assert.ok(nameMatch, `${dirRel}/SKILL.md missing name in frontmatter`);
    assert.equal(nameMatch[1], path.basename(dirRel), `SKILL.md name must match parent directory ${path.basename(dirRel)}`);
    assert.ok(`${plannedRovoTag}-${nameMatch[1]}`.length <= 64, 'Prefixed skill name must be <= 64 chars');
    assert.match(fm[1], /^description:\s*.+/m);
  }

  // Every resource directory and icon file referenced exists
  const resSection = extractSection(yaml, /^resources:\s*$/, /^[a-z]+:\s*$/);
  const resPaths = new Map();
  let curResKey = null;
  for (const line of resSection) {
    const km = line.match(/^  - key:\s*([a-z0-9-]+)\s*$/);
    if (km) curResKey = km[1];
    const pm = line.match(/^    path:\s*(.+?)\s*$/);
    if (pm && curResKey) {
      const p = pm[1].trim();
      assert.ok(fs.existsSync(path.join(ROOT, p)), `Missing resource path: ${p}`);
      resPaths.set(curResKey, p);
    }
  }
  for (const im of yaml.matchAll(/icon:\s*resource:([a-z0-9-]+);([^\s]+)/g)) {
    const base = resPaths.get(im[1]);
    assert.ok(base, `Unknown icon resource key: ${im[1]}`);
    assert.ok(fs.existsSync(path.join(ROOT, base, im[2])), `Missing icon file: ${base}/${im[2]}`);
  }
});

test('static/sandbox shared modules are byte-for-byte synced with src/ and use strictly relative URLs', () => {
  for (const [srcRel, dstRel] of SYNC_PAIRS) {
    const srcBuf = fs.readFileSync(path.join(ROOT, srcRel));
    const dstBuf = fs.readFileSync(path.join(ROOT, dstRel));
    assert.ok(srcBuf.equals(dstBuf), `Out of sync: ${dstRel} differs from ${srcRel}. Run npm run sync:sandbox.`);
  }

  assert.ok(fs.existsSync(path.join(ROOT, 'static/sandbox/.nojekyll')), 'Missing .nojekyll for GitHub Pages');

  const html = readText('static/sandbox/index.html');
  assert.equal(/(?:href|src)=["']\/(?!\/)/.test(html), false, 'index.html must not contain root-absolute href/src paths');
  assert.equal(/on(?:click|input|change|submit)=/i.test(html), false, 'index.html must not use inline event handlers');
});
