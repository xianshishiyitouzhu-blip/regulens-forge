import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { handleMcpMessage, MCP_PROTOCOL_VERSION } from '../src/mcp-server.mjs';
import { resetWorkspaceState } from '../src/storage.mjs';
import { createSandboxServer } from '../server.mjs';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT = path.resolve(__dirname, '..');

function rawGet(port, rawPath, method = 'GET') {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: '127.0.0.1', port, path: rawPath, method },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({
          status: res.statusCode,
          headers: res.headers,
          body: Buffer.concat(chunks).toString('utf8'),
        }));
      }
    );
    req.on('error', reject);
    req.end();
  });
}

test('MCP JSON-RPC 2.0 handler implements initialize, ping, tools/list, tools/call, resources, and prompts', async () => {
  process.env.REGULENS_USE_MEMORY_STORE = '1';
  await resetWorkspaceState();

  const init = await handleMcpMessage({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} });
  assert.equal(init.result.protocolVersion, MCP_PROTOCOL_VERSION);
  assert.equal(init.result.serverInfo.name, 'regulens-compliance-mcp');

  const notif = await handleMcpMessage({ jsonrpc: '2.0', method: 'notifications/initialized' });
  assert.equal(notif, null);

  const ping = await handleMcpMessage({ jsonrpc: '2.0', id: 2, method: 'ping' });
  assert.deepEqual(ping.result, {});

  const list = await handleMcpMessage({ jsonrpc: '2.0', id: 3, method: 'tools/list' });
  assert.equal(list.result.tools.length, 7);

  const driftCall = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 4,
    method: 'tools/call',
    params: { name: 'detect-sop-drift', arguments: { sopId: 'SOP-MFG-104' } },
  });
  assert.equal(driftCall.result.isError, false);
  assert.equal(driftCall.result.structuredContent.verdict, 'CRITICAL_DRIFT');

  const sodCall = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 5,
    method: 'tools/call',
    params: {
      name: 'draft-capa-escalation',
      arguments: {
        sopId: 'SOP-MFG-104',
        title: 'Blocked self review',
        initiatorId: 'u-david-kim',
        qaReviewerId: 'u-david-kim',
        dryRun: true,
      },
    },
  });
  assert.equal(sodCall.result.isError, true);
  assert.equal(sodCall.result.structuredContent.error, 'SOD_VIOLATION');

  const unknownTool = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 6,
    method: 'tools/call',
    params: { name: 'constructor', arguments: {} },
  });
  assert.equal(unknownTool.error.code, -32602);

  const resList = await handleMcpMessage({ jsonrpc: '2.0', id: 7, method: 'resources/list' });
  assert.equal(resList.result.resources.length, 3);

  const resRead = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 8,
    method: 'resources/read',
    params: { uri: 'regulens://skills/sop-drift-auditor' },
  });
  assert.match(resRead.result.contents[0].text, /name:\s*sop-drift-auditor/);

  const prompts = await handleMcpMessage({ jsonrpc: '2.0', id: 9, method: 'prompts/list' });
  assert.equal(prompts.result.prompts.length, 2);

  const promptGet = await handleMcpMessage({
    jsonrpc: '2.0',
    id: 10,
    method: 'prompts/get',
    params: { name: 'sop-change-control-review', arguments: { sopId: 'SOP-QA-405' } },
  });
  assert.match(promptGet.result.messages[0].content.text, /SOP-QA-405/);
});

test('MCP stdio subprocess responds cleanly to both Content-Length LSP framing and NDJSON', async () => {
  const child = spawn(process.execPath, [path.join(ROOT, 'src', 'mcp-server.mjs')], {
    env: { ...process.env, REGULENS_USE_MEMORY_STORE: '1' },
    stdio: ['pipe', 'pipe', 'pipe'],
  });

  const outChunks = [];
  child.stdout.on('data', (c) => outChunks.push(c));

  const msg1 = JSON.stringify({ jsonrpc: '2.0', id: 11, method: 'initialize', params: {} });
  child.stdin.write(`Content-Length: ${Buffer.byteLength(msg1, 'utf8')}\r\n\r\n${msg1}`);

  const msg2 = JSON.stringify({ jsonrpc: '2.0', id: 12, method: 'tools/call', params: { name: 'evaluate-capa-readiness', arguments: { capaId: 'CAPA-2026-043' } } });
  child.stdin.write(`${msg2}\n`);
  child.stdin.end();

  await new Promise((resolve) => child.on('close', resolve));
  const combined = Buffer.concat(outChunks).toString('utf8');
  assert.match(combined, /Content-Length:\s*\d+/);
  assert.match(combined, /"id":11/);
  assert.match(combined, /"id":12/);
  assert.match(combined, /"verdict":"READY"/);
});

test('sandbox static server serves assets with CORS and blocks traversal, .git, and malformed percent-encoding', async () => {
  const server = createSandboxServer(path.join(ROOT, 'static', 'sandbox'));
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address();

  try {
    const home = await rawGet(port, '/');
    assert.equal(home.status, 200);
    assert.equal(home.headers['access-control-allow-origin'], '*');
    assert.match(home.body, /ReguLens Forge/);

    const js = await rawGet(port, '/core/engine.mjs');
    assert.equal(js.status, 200);
    assert.match(js.headers['content-type'], /javascript/);

    const trav1 = await rawGet(port, '/%2e%2e/package.json');
    assert.equal(trav1.status, 403);

    const trav2 = await rawGet(port, '/../../package.json');
    assert.equal(trav2.status, 403);

    const gitProbe = await rawGet(port, '/.git/config');
    assert.equal(gitProbe.status, 403);

    const badPct = await rawGet(port, '/%E0%A4%A');
    assert.equal(badPct.status, 400);

    const missing = await rawGet(port, '/does-not-exist.js');
    assert.equal(missing.status, 404);

    const postDenied = await rawGet(port, '/', 'POST');
    assert.equal(postDenied.status, 405);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
