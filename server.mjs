#!/usr/bin/env node
/**
 * Zero-dependency hardened static server for previewing the ReguLens Forge
 * Custom UI / GitHub Pages interactive sandbox locally on 127.0.0.1.
 */

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, 'static', 'sandbox');

const MIME_TYPES = Object.assign(Object.create(null), {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.md': 'text/markdown; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.yml': 'text/yaml; charset=utf-8',
});

const TRAVERSAL_RE = /(?:\.\.|%2e%2e|%5c|\\|\/\.git(?:\/|$)|%00)/i;

export function createSandboxServer(rootDir = DEFAULT_ROOT) {
  const absRoot = path.resolve(rootDir);

  return http.createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET, HEAD, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(405, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Method Not Allowed');
      return;
    }

    const rawUrl = String(req.url || '/');
    const rawPath = rawUrl.split('?')[0];

    if (TRAVERSAL_RE.test(rawPath)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    let decodedPath;
    try {
      decodedPath = decodeURIComponent(rawPath);
    } catch {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Bad Request: malformed percent-encoding');
      return;
    }

    if (TRAVERSAL_RE.test(decodedPath) || decodedPath.includes('\0')) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    const rel = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    if (rel.startsWith('.git') || rel.includes('/.git') || rel.split('/').some((seg) => seg === '..')) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    let safeTarget = path.resolve(absRoot, rel);
    if (safeTarget !== absRoot && !safeTarget.startsWith(absRoot + path.sep)) {
      res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    try {
      const stat = fs.statSync(safeTarget);
      if (stat.isDirectory()) {
        safeTarget = path.join(safeTarget, 'index.html');
      }
      if (!safeTarget.startsWith(absRoot + path.sep) || !fs.existsSync(safeTarget)) {
        res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('Not Found');
        return;
      }
      const ext = path.extname(safeTarget).toLowerCase();
      const mime = MIME_TYPES[ext] || 'application/octet-stream';
      const data = fs.readFileSync(safeTarget);
      res.writeHead(200, {
        'Content-Type': mime,
        'Content-Length': data.length,
        'Cache-Control': 'no-cache',
      });
      if (req.method === 'HEAD') {
        res.end();
      } else {
        res.end(data);
      }
    } catch {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
    }
  });
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 4173);
  const server = createSandboxServer(DEFAULT_ROOT);
  server.listen(port, '127.0.0.1', () => {
    console.log(`ReguLens Forge sandbox running at http://127.0.0.1:${port}/`);
  });
}
