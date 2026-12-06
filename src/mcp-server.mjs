#!/usr/bin/env node
/**
 * ReguLens Forge — Standalone Model Context Protocol (MCP) Server
 *
 * Implements JSON-RPC 2.0 MCP ("2025-03-26") over stdio (supporting both
 * Content-Length LSP framing and newline-delimited JSON) and optional
 * loopback HTTP (`--http --port 4318`) with zero external dependencies.
 *
 * Exposes the exact 7 tools declared in `manifest.yml` (`modules.rovo:mcp`)
 * plus the 3 `skills/<name>/SKILL.md` playbooks as MCP resources.
 */

import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

import {
  auditSopHandler,
  detectDriftHandler,
  evaluateCapaHandler,
  overviewHandler,
  draftEscalationHandler,
  recordAttestationHandler,
  exportBundleHandler,
} from './index.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..');

export const MCP_PROTOCOL_VERSION = '2025-03-26';
export const SERVER_INFO = Object.freeze({
  name: 'regulens-compliance-mcp',
  title: 'ReguLens Compliance MCP',
  version: '1.0.0',
});

export const MCP_TOOLS = Object.freeze([
  {
    name: 'audit-sop-compliance',
    description: 'Evaluate a controlled Confluence SOP against FDA 21 CFR Part 11, 21 CFR 820 QMSR, ISO 13485:2016, EU MDR, HIPAA, and EU Annex 11 clauses, training coverage, and periodic review windows.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['sopId'],
      properties: {
        sopId: { type: 'string', description: 'Controlled SOP ID (e.g. SOP-MFG-104) or Confluence page ID.' },
        referenceDate: { type: 'string', description: 'Optional ISO date (YYYY-MM-DD) for deterministic evaluation.' },
      },
    },
  },
  {
    name: 'detect-sop-drift',
    description: 'Compare an effective SOP baseline against a draft to detect weakened normative verbs (SHALL to SHOULD/MAY), prohibition flips, broadened tolerances, removed citations, and deleted sections.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        sopId: { type: 'string', description: 'Controlled SOP ID stored in workspace KVS.' },
        baselineText: { type: 'string', description: 'Optional inline effective baseline text override.' },
        draftText: { type: 'string', description: 'Optional inline candidate draft text override.' },
      },
    },
  },
  {
    name: 'evaluate-capa-readiness',
    description: 'Audit a JSM CAPA, deviation, or change control for ISO 14971 RPN, root-cause methodology, linked SOP drift, SLA status, and 21 CFR 11.10(g) separation of duties.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['capaId'],
      properties: {
        capaId: { type: 'string', description: 'CAPA, DEV, or CHG identifier (e.g. CAPA-2026-041) or JSM issue key.' },
        referenceDate: { type: 'string', description: 'Optional ISO date (YYYY-MM-DD).' },
      },
    },
  },
  {
    name: 'get-site-compliance-overview',
    description: 'Aggregate portfolio compliance readiness across Confluence SOPs, JSM CAPAs, regulatory frameworks, entity traceability graph, and SHA-256 ledger integrity.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        framework: {
          type: 'string',
          enum: ['FDA_21CFR11', 'FDA_QMSR', 'ISO_13485', 'EU_MDR', 'HIPAA', 'EU_ANNEX11'],
          description: 'Optional regulatory framework filter.',
        },
        referenceDate: { type: 'string', description: 'Optional ISO date (YYYY-MM-DD).' },
      },
    },
  },
  {
    name: 'draft-capa-escalation',
    description: 'Generate an approval-gated JSM CAPA escalation. Defaults to dryRun=true; requires explicit approvalConfirmed=true and an independent QA reviewer (21 CFR 11.10(g)) to persist.',
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['sopId', 'title', 'initiatorId', 'qaReviewerId'],
      properties: {
        sopId: { type: 'string' },
        title: { type: 'string' },
        initiatorId: { type: 'string' },
        qaReviewerId: { type: 'string' },
        severity: { type: 'number', minimum: 1, maximum: 10 },
        occurrence: { type: 'number', minimum: 1, maximum: 10 },
        detection: { type: 'number', minimum: 1, maximum: 10 },
        dryRun: { type: 'boolean', default: true },
        approvalConfirmed: { type: 'boolean', default: false },
        referenceDate: { type: 'string' },
      },
    },
  },
  {
    name: 'record-esign-attestation',
    description: 'Append a SHA-256 hash-chained 21 CFR Part 11 inspired electronic attestation to Forge KVS, strictly blocking author self-approval.',
    annotations: { readOnlyHint: false, destructiveHint: false },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      required: ['targetType', 'targetId', 'signerId', 'signerName', 'signerRole', 'meaning', 'rationale', 'approvalConfirmed'],
      properties: {
        targetType: { type: 'string', enum: ['SOP', 'CAPA'] },
        targetId: { type: 'string' },
        signerId: { type: 'string' },
        signerName: { type: 'string' },
        signerRole: { type: 'string' },
        meaning: {
          type: 'string',
          enum: ['Authorship', 'Independent QA Review', 'Change Control Approval', 'Regulatory Release'],
        },
        rationale: { type: 'string' },
        approvalConfirmed: { type: 'boolean' },
        timestampUtc: { type: 'string' },
      },
    },
  },
  {
    name: 'export-audit-bundle',
    description: 'Export an inspection-ready audit packet in json, markdown, or formula-safe RFC-4180 csv with live SHA-256 ledger verification proof.',
    annotations: { readOnlyHint: true, idempotentHint: true },
    inputSchema: {
      type: 'object',
      additionalProperties: false,
      properties: {
        format: { type: 'string', enum: ['json', 'markdown', 'csv'], default: 'markdown' },
        referenceDate: { type: 'string' },
      },
    },
  },
]);

const TOOL_DISPATCH = Object.assign(Object.create(null), {
  'audit-sop-compliance': auditSopHandler,
  'detect-sop-drift': detectDriftHandler,
  'evaluate-capa-readiness': evaluateCapaHandler,
  'get-site-compliance-overview': overviewHandler,
  'draft-capa-escalation': draftEscalationHandler,
  'record-esign-attestation': recordAttestationHandler,
  'export-audit-bundle': exportBundleHandler,
});

const SKILL_RESOURCES = [
  {
    uri: 'regulens://skills/sop-drift-auditor',
    name: 'sop-drift-auditor',
    mimeType: 'text/markdown',
    description: 'Rovo skill playbook for Confluence SOP compliance & drift auditing.',
    relPath: 'skills/sop-drift-auditor/SKILL.md',
  },
  {
    uri: 'regulens://skills/capa-root-cause-reviewer',
    name: 'capa-root-cause-reviewer',
    mimeType: 'text/markdown',
    description: 'Rovo skill playbook for JSM CAPA RPN, RCA, and separation-of-duties gating.',
    relPath: 'skills/capa-root-cause-reviewer/SKILL.md',
  },
  {
    uri: 'regulens://skills/part11-evidence-bundler',
    name: 'part11-evidence-bundler',
    mimeType: 'text/markdown',
    description: 'Rovo skill playbook for Part 11 SHA-256 attestations and inspection bundle exports.',
    relPath: 'skills/part11-evidence-bundler/SKILL.md',
  },
];

const MCP_PROMPTS = [
  {
    name: 'fda-pre-inspection-brief',
    description: 'Generate an executive FDA / ISO 13485 pre-inspection readiness briefing using live workspace tools.',
    arguments: [
      { name: 'referenceDate', description: 'Optional ISO-8601 inspection date (YYYY-MM-DD).', required: false },
    ],
  },
  {
    name: 'sop-change-control-review',
    description: 'Audit a specific Confluence SOP draft for normative-verb weakening and tolerance drift.',
    arguments: [
      { name: 'sopId', description: 'Controlled SOP code such as SOP-MFG-104.', required: true },
    ],
  },
];

function jsonRpcResult(id, result) {
  return { jsonrpc: '2.0', id, result };
}

function jsonRpcError(id, code, message, data) {
  const err = { code, message };
  if (data !== undefined) err.data = data;
  return { jsonrpc: '2.0', id: id ?? null, error: err };
}

/**
 * Handle a single decoded JSON-RPC 2.0 MCP message.
 * Returns null for notifications that expect no response.
 */
export async function handleMcpMessage(msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return jsonRpcError(msg?.id ?? null, -32600, 'Invalid JSON-RPC 2.0 request.');
  }

  const { id, method, params } = msg;
  const isNotification = id === undefined;

  if (method === 'notifications/initialized' || method === 'notifications/cancelled') {
    return null;
  }

  if (method === 'initialize') {
    return jsonRpcResult(id, {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {
        tools: { listChanged: false },
        resources: { subscribe: false, listChanged: false },
        prompts: { listChanged: false },
      },
      serverInfo: SERVER_INFO,
      instructions: 'Use ReguLens tools to audit Confluence GxP SOPs, detect normative-verb and tolerance drift, evaluate JSM CAPAs, and export SHA-256 verified Part 11 evidence bundles. Always preview write actions with dryRun=true before asking a human for confirmation.',
    });
  }

  if (method === 'ping') {
    return jsonRpcResult(id, {});
  }

  if (method === 'tools/list') {
    return jsonRpcResult(id, { tools: MCP_TOOLS });
  }

  if (method === 'tools/call') {
    const toolName = String(params?.name || '');
    const fn = TOOL_DISPATCH[toolName];
    if (!fn) {
      return jsonRpcError(id, -32602, `Unknown tool: "${toolName}".`);
    }
    try {
      const output = await fn(params?.arguments || {});
      const isError = output && output.ok === false;
      return jsonRpcResult(id, {
        isError: Boolean(isError),
        content: [
          {
            type: 'text',
            text: JSON.stringify(output, null, 2),
          },
        ],
        structuredContent: output,
      });
    } catch (err) {
      return jsonRpcError(id, -32603, err?.message || 'Internal tool error.');
    }
  }

  if (method === 'resources/list') {
    return jsonRpcResult(id, {
      resources: SKILL_RESOURCES.map(({ uri, name, mimeType, description }) => ({
        uri,
        name,
        mimeType,
        description,
      })),
    });
  }

  if (method === 'resources/read') {
    const uri = String(params?.uri || '');
    const res = SKILL_RESOURCES.find((r) => r.uri === uri);
    if (!res) {
      return jsonRpcError(id, -32002, `Resource not found: "${uri}".`);
    }
    const text = fs.readFileSync(path.join(REPO_ROOT, res.relPath), 'utf8');
    return jsonRpcResult(id, {
      contents: [{ uri: res.uri, mimeType: res.mimeType, text }],
    });
  }

  if (method === 'prompts/list') {
    return jsonRpcResult(id, { prompts: MCP_PROMPTS });
  }

  if (method === 'prompts/get') {
    const pName = String(params?.name || '');
    if (pName === 'fda-pre-inspection-brief') {
      const d = params?.arguments?.referenceDate || '2026-12-06';
      return jsonRpcResult(id, {
        description: MCP_PROMPTS[0].description,
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Call get-site-compliance-overview (referenceDate="${d}") and export-audit-bundle (format="markdown", referenceDate="${d}"), then summarize all non-compliant SOPs, active CRITICAL_DRIFT alerts, separation-of-duties conflicts, and SHA-256 ledger integrity status.`,
            },
          },
        ],
      });
    }
    if (pName === 'sop-change-control-review') {
      const sopId = params?.arguments?.sopId || 'SOP-MFG-104';
      return jsonRpcResult(id, {
        description: MCP_PROMPTS[1].description,
        messages: [
          {
            role: 'user',
            content: {
              type: 'text',
              text: `Follow skill sop-drift-auditor: call audit-sop-compliance and detect-sop-drift for sopId="${sopId}". Cite SHA-256 digests and exact regulatory clauses, and advise whether a JSM CAPA escalation is required.`,
            },
          },
        ],
      });
    }
    return jsonRpcError(id, -32602, `Unknown prompt: "${pName}".`);
  }

  if (isNotification) return null;
  return jsonRpcError(id, -32601, `Method not found: "${method}".`);
}

function writeStdioResponse(obj, mode) {
  const json = JSON.stringify(obj);
  if (mode === 'lsp') {
    const byteLen = Buffer.byteLength(json, 'utf8');
    process.stdout.write(`Content-Length: ${byteLen}\r\n\r\n${json}`);
  } else {
    process.stdout.write(`${json}\n`);
  }
}

function startStdioServer() {
  let buffer = Buffer.alloc(0);

  const processBuffer = async () => {
    while (buffer.length > 0) {
      const asAscii = buffer.toString('utf8', 0, Math.min(buffer.length, 32));
      if (/^content-length:/i.test(asAscii)) {
        const sepIdx = buffer.indexOf('\r\n\r\n');
        if (sepIdx === -1) return;
        const header = buffer.slice(0, sepIdx).toString('utf8');
        const match = header.match(/content-length:\s*(\d+)/i);
        if (!match) {
          buffer = Buffer.alloc(0);
          return;
        }
        const len = Number(match[1]);
        const bodyStart = sepIdx + 4;
        if (buffer.length < bodyStart + len) return;
        const body = buffer.slice(bodyStart, bodyStart + len).toString('utf8');
        buffer = buffer.slice(bodyStart + len);
        try {
          const parsed = JSON.parse(body);
          const reply = await handleMcpMessage(parsed);
          if (reply !== null) writeStdioResponse(reply, 'lsp');
        } catch {
          writeStdioResponse(jsonRpcError(null, -32700, 'Parse error.'), 'lsp');
        }
      } else {
        const nlIdx = buffer.indexOf('\n');
        if (nlIdx === -1) return;
        const line = buffer.slice(0, nlIdx).toString('utf8').trim();
        buffer = buffer.slice(nlIdx + 1);
        if (!line) continue;
        try {
          const parsed = JSON.parse(line);
          const reply = await handleMcpMessage(parsed);
          if (reply !== null) writeStdioResponse(reply, 'ndjson');
        } catch {
          writeStdioResponse(jsonRpcError(null, -32700, 'Parse error.'), 'ndjson');
        }
      }
    }
  };

  let chain = Promise.resolve();
  process.stdin.on('data', (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    chain = chain.then(() => processBuffer());
  });
}

function startHttpServer(port) {
  const server = http.createServer((req, res) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, GET, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    if (req.method === 'GET' && (req.url === '/' || req.url === '/health')) {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: true, server: SERVER_INFO, protocolVersion: MCP_PROTOCOL_VERSION, tools: MCP_TOOLS.length }));
      return;
    }

    if (req.method === 'POST' && req.url === '/mcp') {
      const chunks = [];
      let total = 0;
      const MAX_BYTES = 1_048_576;
      req.on('data', (chunk) => {
        total += chunk.length;
        if (total <= MAX_BYTES) chunks.push(chunk);
      });
      req.on('end', async () => {
        if (total > MAX_BYTES) {
          res.writeHead(413, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(jsonRpcError(null, -32600, 'Payload exceeds 1 MiB limit.')));
          return;
        }
        try {
          const msg = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const reply = await handleMcpMessage(msg);
          if (reply === null) {
            res.writeHead(202);
            res.end();
            return;
          }
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(reply));
        } catch {
          res.writeHead(400, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(jsonRpcError(null, -32700, 'Parse error.')));
        }
      });
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Not found. POST JSON-RPC 2.0 requests to /mcp.' }));
  });

  server.listen(port, '127.0.0.1', () => {
    process.stderr.write(`ReguLens Compliance MCP listening on http://127.0.0.1:${port}/mcp\n`);
  });
  return server;
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const args = process.argv.slice(2);
  if (args.includes('--http')) {
    const portIdx = args.indexOf('--port');
    const port = portIdx >= 0 ? Number(args[portIdx + 1]) || 4318 : 4318;
    startHttpServer(port);
  } else {
    startStdioServer();
  }
}
