/**
 * Atlassian Forge Entrypoint — ReguLens Forge
 *
 * Exports every handler declared under `modules.function` in `manifest.yml`:
 *   - UI Custom UI Resolver (`resolverHandler`)
 *   - 7 Rovo Agent & Rovo MCP Action Handlers
 *   - 2 Product Event Trigger Handlers (`avi:confluence:updated:page`, `avi:jira:updated:issue`)
 *
 * Designed to run seamlessly inside Atlassian Forge (`nodejs22.x` with `@forge/api`,
 * `@forge/kvs`, and `@forge/resolver`) AND directly in local Node.js with zero
 * runtime dependencies using the built-in memory store and synthetic fixtures.
 */

import { detectSopDrift } from './core/drift.mjs';
import {
  auditSopCompliance,
  evaluateCapaReadiness,
  getSiteComplianceOverview,
  draftCapaEscalation,
  recordEsignAttestation,
  exportAuditBundle,
  verifyLedgerChain,
  runRovoAgentTurn,
} from './core/engine.mjs';
import { DEFAULT_REFERENCE_DATE } from './core/regulations.mjs';
import {
  loadWorkspaceState,
  saveWorkspaceState,
  resetWorkspaceState,
  getStorageBackendName,
} from './storage.mjs';

function extractParams(payload) {
  if (!payload || typeof payload !== 'object') return {};
  if (payload.inputs && typeof payload.inputs === 'object') return payload.inputs;
  if (payload.payload && typeof payload.payload === 'object') return payload.payload;
  return payload;
}

async function resolveForgeApi() {
  try {
    const mod = await import('@forge/api');
    return mod;
  } catch {
    return null;
  }
}

/**
 * Optional Confluence REST API v2 enrichment when executing inside Atlassian Cloud.
 */
async function tryFetchConfluencePage(pageId) {
  const api = await resolveForgeApi();
  if (!api || typeof api.asApp !== 'function' || typeof api.route !== 'function') {
    return null;
  }
  try {
    const res = await api.asApp().requestConfluence(
      api.route`/wiki/api/v2/pages/${String(pageId)}?body-format=storage`,
      { headers: { Accept: 'application/json' } }
    );
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

/**
 * Optional Jira / JSM REST API v3 enrichment when executing inside Atlassian Cloud.
 */
async function tryFetchJiraIssue(issueKey) {
  const api = await resolveForgeApi();
  if (!api || typeof api.asApp !== 'function' || typeof api.route !== 'function') {
    return null;
  }
  try {
    const res = await api.asApp().requestJira(
      api.route`/rest/api/3/issue/${String(issueKey)}`,
      { headers: { Accept: 'application/json' } }
    );
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  }
}

function findSop(state, sopId) {
  const key = String(sopId || '').trim();
  if (!key) return null;
  const upper = key.toUpperCase();
  return (state.sops || []).find(
    (s) => s.id.toUpperCase() === upper || String(s.confluencePageId) === key
  ) || null;
}

function findCapa(state, capaId) {
  const key = String(capaId || '').trim();
  if (!key) return null;
  const upper = key.toUpperCase();
  return (state.capas || []).find(
    (c) => c.id.toUpperCase() === upper || String(c.jsmKey || '').toUpperCase() === upper
  ) || null;
}

export async function auditSopHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const sop = findSop(state, params.sopId);
  const refDate = params.referenceDate || DEFAULT_REFERENCE_DATE;
  if (!sop) {
    return {
      ok: false,
      error: 'SOP_NOT_FOUND',
      message: `SOP "${params.sopId || ''}" not found. Known IDs: ${state.sops.map((s) => s.id).join(', ')}.`,
    };
  }
  const result = auditSopCompliance(sop, state, refDate);
  result.storageBackend = await getStorageBackendName();
  return result;
}

export async function detectDriftHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const hasInline = typeof params.baselineText === 'string' && typeof params.draftText === 'string';

  if (hasInline) {
    return {
      ok: true,
      source: 'inline',
      ...detectSopDrift(params.baselineText, params.draftText, {
        sopId: params.sopId || 'INLINE-COMPARISON',
        baselineVersion: params.baselineVersion || 'baseline',
        draftVersion: params.draftVersion || 'draft',
      }),
    };
  }

  const sop = findSop(state, params.sopId);
  if (!sop) {
    return {
      ok: false,
      error: 'SOP_NOT_FOUND',
      message: 'Provide a valid sopId or both baselineText and draftText.',
    };
  }

  return {
    ok: true,
    source: 'workspace',
    ...detectSopDrift(sop.baselineText, sop.draftText, {
      sopId: sop.id,
      baselineVersion: sop.effectiveVersion,
      draftVersion: sop.draftVersion,
    }),
  };
}

export async function evaluateCapaHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const capa = findCapa(state, params.capaId);
  const refDate = params.referenceDate || DEFAULT_REFERENCE_DATE;
  if (!capa) {
    return {
      ok: false,
      error: 'CAPA_NOT_FOUND',
      message: `CAPA "${params.capaId || ''}" not found. Known IDs: ${state.capas.map((c) => c.id).join(', ')}.`,
    };
  }
  const result = evaluateCapaReadiness(capa, state, refDate);
  result.storageBackend = await getStorageBackendName();
  return result;
}

export async function overviewHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const result = getSiteComplianceOverview(state, {
    framework: params.framework,
    referenceDate: params.referenceDate || DEFAULT_REFERENCE_DATE,
  });
  result.storageBackend = await getStorageBackendName();
  return result;
}

export async function draftEscalationHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const res = draftCapaEscalation(params, state, params.referenceDate || DEFAULT_REFERENCE_DATE);
  if (res.ok && res.persisted) {
    await saveWorkspaceState(state);
  }
  return res;
}

export async function recordAttestationHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  const res = recordEsignAttestation(
    params,
    state,
    params.timestampUtc || new Date().toISOString().replace(/\.\d{3}Z$/, 'Z')
  );
  if (res.ok) {
    await saveWorkspaceState(state);
  }
  return res;
}

export async function exportBundleHandler(payload) {
  const params = extractParams(payload);
  const state = await loadWorkspaceState();
  return exportAuditBundle(
    state,
    params.format || 'markdown',
    params.referenceDate || DEFAULT_REFERENCE_DATE
  );
}

/**
 * Product trigger: avi:confluence:updated:page
 * Automatically checks updated Confluence SOP pages for normative-verb or tolerance drift.
 */
export async function onConfluencePageUpdated(event) {
  const state = await loadWorkspaceState();
  const pageId = String(event?.content?.id || event?.page?.id || event?.pageId || '');
  const sop = findSop(state, pageId || event?.sopId);
  const livePage = pageId ? await tryFetchConfluencePage(pageId) : null;

  if (!sop) {
    return {
      ok: true,
      handled: false,
      eventType: 'avi:confluence:updated:page',
      reason: `Page "${pageId || 'unknown'}" is not registered as a controlled ReguLens SOP.`,
    };
  }

  const candidateDraft = typeof event?.draftText === 'string'
    ? event.draftText
    : livePage?.body?.storage?.value
      ? String(livePage.body.storage.value).replace(/<[^>]+>/g, '\n')
      : sop.draftText;

  sop.draftText = candidateDraft;
  const drift = detectSopDrift(sop.baselineText, sop.draftText, {
    sopId: sop.id,
    baselineVersion: sop.effectiveVersion,
    draftVersion: sop.draftVersion,
  });

  const record = {
    eventType: 'avi:confluence:updated:page',
    timestampUtc: event?.timestampUtc || `${DEFAULT_REFERENCE_DATE}T12:00:00Z`,
    sopId: sop.id,
    pageId: sop.confluencePageId,
    verdict: drift.verdict,
    riskScore: drift.riskScore,
    requiresChangeControl: drift.requiresChangeControl,
    findingCount: drift.findings.length,
  };
  state.triggerEvents = [record, ...(state.triggerEvents || [])].slice(0, 50);
  await saveWorkspaceState(state);

  return { ok: true, handled: true, triggerRecord: record, drift };
}

/**
 * Product trigger: avi:jira:updated:issue
 * Automatically re-evaluates CAPA RPN, SLA, and Separation-of-Duties compliance when a JSM issue updates.
 */
export async function onJiraIssueUpdated(event) {
  const state = await loadWorkspaceState();
  const issueKey = String(event?.issue?.key || event?.capaId || '');
  const capa = findCapa(state, issueKey);
  if (issueKey) {
    await tryFetchJiraIssue(issueKey);
  }

  if (!capa) {
    return {
      ok: true,
      handled: false,
      eventType: 'avi:jira:updated:issue',
      reason: `Issue "${issueKey || 'unknown'}" is not tracked as a ReguLens CAPA/Deviation record.`,
    };
  }

  if (typeof event?.qaApproverId === 'string' && event.qaApproverId.trim()) {
    capa.qaApproverId = event.qaApproverId.trim();
    capa.qaApproverName = String(event?.qaApproverName || capa.qaApproverId);
  }
  if (typeof event?.effectivenessVerified === 'boolean') {
    capa.effectivenessVerified = event.effectivenessVerified;
  }

  const readiness = evaluateCapaReadiness(capa, state, event?.referenceDate || DEFAULT_REFERENCE_DATE);
  const record = {
    eventType: 'avi:jira:updated:issue',
    timestampUtc: event?.timestampUtc || `${DEFAULT_REFERENCE_DATE}T12:00:00Z`,
    capaId: capa.id,
    jsmKey: capa.jsmKey,
    verdict: readiness.verdict,
    sodValid: readiness.sodValid,
    rpnScore: readiness.rpn.score,
    blockerCount: readiness.blockers.length,
  };
  state.triggerEvents = [record, ...(state.triggerEvents || [])].slice(0, 50);
  await saveWorkspaceState(state);

  return { ok: true, handled: true, triggerRecord: record, readiness };
}

/**
 * Unified Custom UI Resolver dispatcher (supports direct calls AND `@forge/resolver` bridge shape).
 */
const RESOLVER_ROUTES = Object.assign(Object.create(null), {
  getOverview: (params) => overviewHandler(params),
  auditSop: (params) => auditSopHandler(params),
  detectDrift: (params) => detectDriftHandler(params),
  evaluateCapa: (params) => evaluateCapaHandler(params),
  draftEscalation: (params) => draftEscalationHandler(params),
  recordAttestation: (params) => recordAttestationHandler(params),
  exportBundle: (params) => exportBundleHandler(params),
  verifyLedger: async () => {
    const state = await loadWorkspaceState();
    return { ok: true, ledgerVerification: verifyLedgerChain(state.ledger), ledger: state.ledger };
  },
  askAgent: async (params) => {
    const state = await loadWorkspaceState();
    return {
      ok: true,
      ...runRovoAgentTurn(params?.query || '', state, params?.referenceDate || DEFAULT_REFERENCE_DATE),
    };
  },
  resetDemoState: async () => {
    const state = await resetWorkspaceState();
    return { ok: true, reset: true, overview: getSiteComplianceOverview(state) };
  },
});

export async function resolverHandler(req) {
  const fnKey = req?.call?.functionKey || req?.functionKey || req?.action || 'getOverview';
  const params = req?.call?.payload || req?.payload || req?.params || {};
  const handler = RESOLVER_ROUTES[fnKey];
  if (!handler) {
    return {
      ok: false,
      error: 'UNKNOWN_RESOLVER_ACTION',
      message: `Unsupported resolver function "${String(fnKey)}".`,
      available: Object.keys(RESOLVER_ROUTES),
    };
  }
  return handler(params);
}
