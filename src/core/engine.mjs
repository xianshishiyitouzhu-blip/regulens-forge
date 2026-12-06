/**
 * ReguLens Forge — Deterministic GxP Compliance, CAPA Readiness & Evidence Chain Engine.
 *
 * Pure ESM, zero runtime dependencies. Shared identically between:
 *   - Atlassian Forge resolvers, Rovo Agent actions, and event triggers (src/index.js)
 *   - Standalone JSON-RPC 2.0 MCP server (src/mcp-server.mjs)
 *   - CLI inspector (src/cli.mjs)
 *   - Browser Custom UI & live GitHub Pages interactive sandbox (static/sandbox/)
 */

import { sha256Hex, canonicalJson, GENESIS_HASH } from './sha256.mjs';
import {
  FRAMEWORKS,
  CLAUSE_BY_ID,
  VALID_SIGNATURE_MEANINGS,
  VALID_RCA_METHODS,
  DEFAULT_REFERENCE_DATE,
} from './regulations.mjs';
import { detectSopDrift } from './drift.mjs';

const MS_PER_DAY = 86_400_000;
const TRAINING_PASS_PCT = 95;
const TRAINING_WARN_PCT = 88;
const REVIEW_DUE_SOON_DAYS = 30;
const FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

export function parseIsoDate(dateStr, fallback = DEFAULT_REFERENCE_DATE) {
  const candidate = typeof dateStr === 'string' && /^\d{4}-\d{2}-\d{2}/.test(dateStr.trim())
    ? dateStr.trim().slice(0, 10)
    : fallback;
  const parsed = Date.parse(`${candidate}T00:00:00Z`);
  if (Number.isNaN(parsed)) {
    return Date.parse(`${fallback}T00:00:00Z`);
  }
  return parsed;
}

export function diffDays(fromIso, toIso) {
  return Math.round((parseIsoDate(toIso) - parseIsoDate(fromIso)) / MS_PER_DAY);
}

/**
 * Compute ISO 14971 / ICH Q9 Risk Priority Number (RPN = S * O * D).
 */
export function computeRpn(severity, occurrence, detection) {
  const s = clampRating(severity);
  const o = clampRating(occurrence);
  const d = clampRating(detection);
  const score = s * o * d;
  let tier = 'LOW';
  if (score >= 200) tier = 'CRITICAL';
  else if (score >= 100) tier = 'HIGH';
  else if (score >= 40) tier = 'MODERATE';
  return { severity: s, occurrence: o, detection: d, score, tier };
}

function clampRating(value) {
  const n = Number(value);
  if (!Number.isFinite(n)) return 1;
  return Math.min(10, Math.max(1, Math.round(n)));
}

/**
 * Neutralize spreadsheet formula injection and encode RFC-4180 CSV field.
 */
export function csvCell(raw) {
  if (raw === null || raw === undefined) return '""';
  let str = String(raw);
  if (FORMULA_PREFIX_RE.test(str)) {
    str = `'${str}`;
  }
  const escaped = str.replace(/"/g, '""');
  return `"${escaped}"`;
}

/**
 * Compute deterministic SHA-256 hash of a SOP document or CAPA record.
 */
export function computeRecordHash(recordType, record) {
  if (recordType === 'SOP') {
    return sha256Hex(canonicalJson({
      type: 'SOP',
      id: record.id,
      version: record.draftVersion || record.effectiveVersion,
      content: record.draftText || record.baselineText,
      ownerId: record.ownerId,
      nextReviewDate: record.nextReviewDate,
    }));
  }
  return sha256Hex(canonicalJson({
    type: 'CAPA',
    id: record.id,
    status: record.status,
    title: record.title,
    authorId: record.authorId,
    qaApproverId: record.qaApproverId,
    affectedSopIds: [...(record.affectedSopIds || [])].sort(),
    rpn: [record.severity, record.occurrence, record.detection],
    rootCauseSummary: record.rootCauseSummary,
    containmentAction: record.containmentAction,
    effectivenessVerified: Boolean(record.effectivenessVerified),
  }));
}

/**
 * Build an immutable SHA-256 hash-chained electronic attestation ledger entry.
 */
export function buildLedgerEntry(prevEntry, payload) {
  const seq = prevEntry ? prevEntry.seq + 1 : 1;
  const prevHash = prevEntry ? prevEntry.entryHash : GENESIS_HASH;
  const body = {
    seq,
    timestampUtc: String(payload.timestampUtc),
    targetType: String(payload.targetType),
    targetId: String(payload.targetId),
    targetVersion: String(payload.targetVersion || '1.0'),
    documentHash: String(payload.documentHash),
    signerId: String(payload.signerId),
    signerName: String(payload.signerName),
    signerRole: String(payload.signerRole),
    meaning: String(payload.meaning),
    rationale: String(payload.rationale),
    prevHash,
  };
  const entryHash = sha256Hex(canonicalJson(body));
  return { ...body, entryHash };
}

/**
 * Verify every sequence link and SHA-256 digest of the evidence ledger from genesis to head.
 */
export function verifyLedgerChain(entries) {
  const list = Array.isArray(entries) ? entries : [];
  let expectedPrev = GENESIS_HASH;
  for (let i = 0; i < list.length; i += 1) {
    const entry = list[i];
    const expectedSeq = i + 1;
    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        entryCount: list.length,
        headHash: list.length > 0 ? list[list.length - 1].entryHash : GENESIS_HASH,
        brokenAtSeq: entry.seq ?? expectedSeq,
        reason: `Sequence mismatch at index ${i}: expected seq ${expectedSeq}, found ${entry.seq}.`,
        expectedHash: expectedPrev,
        observedHash: entry.entryHash || null,
      };
    }
    if (entry.prevHash !== expectedPrev) {
      return {
        valid: false,
        entryCount: list.length,
        headHash: list[list.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Broken chain link at seq #${entry.seq}: prevHash does not match entry #${entry.seq - 1} digest.`,
        expectedHash: expectedPrev,
        observedHash: entry.prevHash,
      };
    }
    const recomputed = sha256Hex(canonicalJson({
      seq: entry.seq,
      timestampUtc: String(entry.timestampUtc),
      targetType: String(entry.targetType),
      targetId: String(entry.targetId),
      targetVersion: String(entry.targetVersion || '1.0'),
      documentHash: String(entry.documentHash),
      signerId: String(entry.signerId),
      signerName: String(entry.signerName),
      signerRole: String(entry.signerRole),
      meaning: String(entry.meaning),
      rationale: String(entry.rationale),
      prevHash: entry.prevHash,
    }));
    if (recomputed !== entry.entryHash) {
      return {
        valid: false,
        entryCount: list.length,
        headHash: list[list.length - 1].entryHash,
        brokenAtSeq: entry.seq,
        reason: `Payload digest tampered at seq #${entry.seq} (${entry.targetId} — ${entry.signerName}).`,
        expectedHash: recomputed,
        observedHash: entry.entryHash,
      };
    }
    expectedPrev = entry.entryHash;
  }
  return {
    valid: true,
    entryCount: list.length,
    headHash: list.length > 0 ? list[list.length - 1].entryHash : GENESIS_HASH,
    brokenAtSeq: null,
    reason: list.length === 0 ? 'Empty ledger at genesis state.' : `All ${list.length} chained SHA-256 attestations verified intact.`,
    expectedHash: null,
    observedHash: null,
  };
}

/**
 * Audit a controlled Confluence SOP against linked regulatory clauses, drift, training & review cycle.
 */
export function auditSopCompliance(sop, state, referenceDate = DEFAULT_REFERENCE_DATE) {
  if (!sop) {
    return { ok: false, error: 'SOP_NOT_FOUND', message: 'Requested SOP record does not exist.' };
  }
  const refIso = new Date(parseIsoDate(referenceDate)).toISOString().slice(0, 10);
  const daysToReview = diffDays(refIso, sop.nextReviewDate);
  let reviewStatus = 'CURRENT';
  if (daysToReview < 0) reviewStatus = 'OVERDUE';
  else if (daysToReview <= REVIEW_DUE_SOON_DAYS) reviewStatus = 'DUE_SOON';

  const trainingPct = sop.trainingTotal > 0
    ? Number(((sop.trainingCompleted / sop.trainingTotal) * 100).toFixed(1))
    : 0;
  let trainingStatus = 'PASS';
  if (trainingPct < TRAINING_WARN_PCT) trainingStatus = 'FAIL';
  else if (trainingPct < TRAINING_PASS_PCT) trainingStatus = 'WARN';

  const drift = detectSopDrift(sop.baselineText, sop.draftText, {
    sopId: sop.id,
    baselineVersion: sop.effectiveVersion,
    draftVersion: sop.draftVersion,
  });

  const linkedCapas = (state.capas || []).filter((c) => (c.affectedSopIds || []).includes(sop.id));
  const openCriticalCapas = linkedCapas.filter((c) => {
    const rpn = computeRpn(c.severity, c.occurrence, c.detection);
    return c.status !== 'Closed' && (rpn.tier === 'CRITICAL' || rpn.tier === 'HIGH');
  });

  const attestations = (state.ledger || []).filter((e) => e.targetType === 'SOP' && e.targetId === sop.id);
  const hasIndependentQaAttestation = attestations.some(
    (a) => a.signerId !== sop.authorId && a.meaning !== 'Authorship'
  );
  const hasControlledHeader = Boolean(
    sop.id && sop.effectiveVersion && sop.ownerId && sop.qaOwnerId && sop.ownerId !== sop.qaOwnerId
  );

  const clauseResults = [];
  let earnedWeight = 0;
  let totalWeight = 0;

  for (const clauseId of sop.clauseIds || []) {
    const clause = CLAUSE_BY_ID.get(clauseId);
    if (!clause) continue;
    totalWeight += clause.weight;
    let passed = true;
    let detail = 'Control verified.';

    switch (clause.checkType) {
      case 'controlledHeader':
        passed = hasControlledHeader;
        detail = passed
          ? `Controlled copy metadata complete (${sop.id} v${sop.effectiveVersion}, distinct owner & QA owner).`
          : 'Missing document owner, version, or independent QA owner metadata.';
        break;
      case 'periodicReview':
        passed = reviewStatus !== 'OVERDUE';
        detail = reviewStatus === 'OVERDUE'
          ? `Periodic review overdue by ${Math.abs(daysToReview)} day(s) (due ${sop.nextReviewDate}).`
          : reviewStatus === 'DUE_SOON'
            ? `Periodic review due in ${daysToReview} day(s) (${sop.nextReviewDate}).`
            : `Periodic review current (${daysToReview} days remaining until ${sop.nextReviewDate}).`;
        break;
      case 'trainingCoverage':
        passed = trainingPct >= TRAINING_PASS_PCT;
        detail = passed
          ? `Training acknowledgement at ${trainingPct}% (${sop.trainingCompleted}/${sop.trainingTotal}, threshold >= ${TRAINING_PASS_PCT}%).`
          : `Training acknowledgement at ${trainingPct}% (${sop.trainingCompleted}/${sop.trainingTotal}) — below ${TRAINING_PASS_PCT}% GxP threshold.`;
        break;
      case 'noCriticalDrift':
        passed = drift.verdict !== 'CRITICAL_DRIFT' && drift.verdict !== 'MAJOR_DRIFT';
        detail = passed
          ? `Draft status ${drift.verdict} (risk ${drift.riskScore}/100).`
          : `Unapproved ${drift.verdict}: ${drift.findings.length} regulatory finding(s), risk ${drift.riskScore}/100.`;
        break;
      case 'attestationPresent':
        passed = attestations.length > 0;
        detail = passed
          ? `${attestations.length} SHA-256 ledger attestation(s) linked.`
          : 'No immutable electronic attestation found in Part 11 evidence ledger.';
        break;
      case 'separationOfDuties':
        passed = sop.authorId !== sop.qaOwnerId && (attestations.length === 0 || hasIndependentQaAttestation);
        detail = passed
          ? `Author (${sop.authorId}) separated from QA owner (${sop.qaOwnerId}).`
          : `Separation of duties gap: author (${sop.authorId}) requires independent QA review sign-off.`;
        break;
      case 'capaLinkage':
        passed = openCriticalCapas.length === 0;
        detail = passed
          ? 'No open High/Critical CAPAs blocking SOP revision.'
          : `${openCriticalCapas.length} open High/Critical CAPA(s): ${openCriticalCapas.map((c) => c.id).join(', ')}.`;
        break;
      default:
        passed = true;
    }

    if (passed) {
      earnedWeight += clause.weight;
    }
    clauseResults.push({
      id: clause.id,
      citation: clause.citation,
      framework: clause.framework,
      title: clause.title,
      weight: clause.weight,
      status: passed ? 'PASS' : 'FAIL',
      detail,
    });
  }

  // Secondary penalty for unlinked critical drift even if few clauses matched
  let score = totalWeight > 0 ? Math.round((earnedWeight / totalWeight) * 100) : 100;
  if (drift.verdict === 'CRITICAL_DRIFT') score = Math.min(score, 58);
  else if (drift.verdict === 'MAJOR_DRIFT') score = Math.min(score, 74);
  if (reviewStatus === 'OVERDUE') score = Math.min(score, 68);
  if (trainingPct < TRAINING_WARN_PCT) score = Math.min(score, 72);

  let status = 'COMPLIANT';
  if (score < 70 || drift.verdict === 'CRITICAL_DRIFT' || reviewStatus === 'OVERDUE') {
    status = 'NON_COMPLIANT';
  } else if (score < 90 || drift.verdict === 'MAJOR_DRIFT' || reviewStatus === 'DUE_SOON' || trainingStatus !== 'PASS' || openCriticalCapas.length > 0) {
    status = 'REVIEW_REQUIRED';
  }

  const blockers = clauseResults.filter((c) => c.status === 'FAIL').map((c) => `${c.citation}: ${c.detail}`);

  return {
    ok: true,
    referenceDate: refIso,
    sopId: sop.id,
    confluencePageId: sop.confluencePageId,
    ari: sop.ari,
    title: sop.title,
    department: sop.department,
    site: sop.site,
    effectiveVersion: sop.effectiveVersion,
    draftVersion: sop.draftVersion,
    frameworks: sop.frameworks,
    ownerId: sop.ownerId,
    ownerName: sop.ownerName,
    authorId: sop.authorId,
    qaOwnerId: sop.qaOwnerId,
    qaOwnerName: sop.qaOwnerName,
    lastReviewedDate: sop.lastReviewedDate,
    nextReviewDate: sop.nextReviewDate,
    daysToReview,
    reviewStatus,
    trainingCompleted: sop.trainingCompleted,
    trainingTotal: sop.trainingTotal,
    trainingPct,
    trainingStatus,
    attestationCount: attestations.length,
    hasIndependentQaAttestation,
    linkedCapaIds: linkedCapas.map((c) => c.id),
    openHighCriticalCapaIds: openCriticalCapas.map((c) => c.id),
    documentHash: computeRecordHash('SOP', sop),
    driftSummary: {
      verdict: drift.verdict,
      riskScore: drift.riskScore,
      findingCount: drift.findings.length,
      counts: drift.summaryCounts,
      requiresChangeControl: drift.requiresChangeControl,
    },
    score,
    status,
    clauseResults,
    blockers,
  };
}

/**
 * Evaluate a JSM CAPA / Deviation / Change Control ticket for ISO 14971 RPN,
 * root-cause completeness, linked SOP drift, SLA status, and 21 CFR 11.10(g) SoD.
 */
export function evaluateCapaReadiness(capa, state, referenceDate = DEFAULT_REFERENCE_DATE) {
  if (!capa) {
    return { ok: false, error: 'CAPA_NOT_FOUND', message: 'Requested CAPA/JSM record does not exist.' };
  }
  const refIso = new Date(parseIsoDate(referenceDate)).toISOString().slice(0, 10);
  const rpn = computeRpn(capa.severity, capa.occurrence, capa.detection);
  const daysUntilDue = diffDays(refIso, capa.dueDate);

  let slaStatus = 'ON_TRACK';
  if (capa.status !== 'Closed') {
    if (daysUntilDue < 0) slaStatus = 'BREACHED';
    else if (daysUntilDue <= 7) slaStatus = 'AT_RISK';
  }

  const sopMap = new Map((state.sops || []).map((s) => [s.id, s]));
  const impactedSops = (capa.affectedSopIds || []).map((id) => {
    const s = sopMap.get(id);
    if (!s) return { sopId: id, found: false, driftVerdict: 'UNKNOWN', riskScore: 0 };
    const d = detectSopDrift(s.baselineText, s.draftText, { sopId: s.id });
    return { sopId: s.id, title: s.title, found: true, driftVerdict: d.verdict, riskScore: d.riskScore };
  });

  const sodValid = Boolean(capa.authorId && capa.qaApproverId && capa.authorId !== capa.qaApproverId);
  const containmentOk = Boolean(capa.containmentAction && capa.containmentAction.trim().length >= 15);
  const rcaMethodOk = VALID_RCA_METHODS.includes(capa.rcaMethod);
  const rcaSummaryOk = Boolean(capa.rootCauseSummary && capa.rootCauseSummary.trim().length >= 20);
  const hasSopLink = impactedSops.length > 0 && impactedSops.every((s) => s.found);
  const noUnresolvedCriticalDrift = impactedSops.every((s) => s.driftVerdict !== 'CRITICAL_DRIFT');
  const effectivenessOk = Boolean(capa.effectivenessVerified);

  const checks = [
    {
      key: 'separationOfDuties',
      label: 'Separation of duties (21 CFR §11.10(g))',
      citation: '21 CFR §11.10(g)',
      critical: true,
      passed: sodValid,
      detail: sodValid
        ? `Author (${capa.authorId}) is independent from QA approver (${capa.qaApproverId}).`
        : `CONFLICT: Author (${capa.authorId}) cannot self-approve as QA approver (${capa.qaApproverId || 'UNASSIGNED'}).`,
    },
    {
      key: 'containment',
      label: 'Immediate containment action',
      citation: 'ISO 13485 §8.3',
      critical: true,
      passed: containmentOk,
      detail: containmentOk ? capa.containmentAction : 'Missing documented immediate containment action.',
    },
    {
      key: 'rootCause',
      label: 'Recognized root-cause methodology',
      citation: 'ISO 13485 §8.5.2(b)',
      critical: true,
      passed: rcaMethodOk && rcaSummaryOk,
      detail: rcaMethodOk && rcaSummaryOk
        ? `${capa.rcaMethod}: ${capa.rootCauseSummary}`
        : `Incomplete RCA (method "${capa.rcaMethod || 'none'}", valid: ${VALID_RCA_METHODS.join(', ')}).`,
    },
    {
      key: 'sopLinkage',
      label: 'Affected Confluence SOP traceability',
      citation: 'ISO 13485 §4.2.4 / 21 CFR §820.35',
      critical: false,
      passed: hasSopLink,
      detail: hasSopLink
        ? `Linked to ${impactedSops.map((s) => s.sopId).join(', ')}.`
        : 'No valid Confluence SOP linked to this record.',
    },
    {
      key: 'sopDriftClear',
      label: 'No unresolved CRITICAL SOP drift',
      citation: 'ISO 13485 §7.5.6',
      critical: rpn.tier === 'CRITICAL' || rpn.tier === 'HIGH',
      passed: noUnresolvedCriticalDrift,
      detail: noUnresolvedCriticalDrift
        ? 'All linked SOP drafts free of CRITICAL_DRIFT.'
        : `Blocked by active CRITICAL_DRIFT on: ${impactedSops.filter((s) => s.driftVerdict === 'CRITICAL_DRIFT').map((s) => s.sopId).join(', ')}.`,
    },
    {
      key: 'effectiveness',
      label: 'Effectiveness verification completed',
      citation: 'ISO 13485 §8.5.2(f)',
      critical: rpn.tier === 'CRITICAL',
      passed: effectivenessOk,
      detail: effectivenessOk
        ? `Verified on ${capa.effectivenessCheckDate || 'recorded date'}.`
        : `Pending effectiveness check (scheduled ${capa.effectivenessCheckDate || 'TBD'}).`,
    },
  ];

  const criticalFailures = checks.filter((c) => c.critical && !c.passed);
  const nonCriticalFailures = checks.filter((c) => !c.critical && !c.passed);
  const passedCount = checks.filter((c) => c.passed).length;
  const readinessScore = Math.round((passedCount / checks.length) * 100);

  let verdict = 'READY';
  if (criticalFailures.length > 0 || slaStatus === 'BREACHED') {
    verdict = 'BLOCKED';
  } else if (nonCriticalFailures.length > 0 || slaStatus === 'AT_RISK') {
    verdict = 'CONDITIONAL';
  }

  const attestations = (state.ledger || []).filter((e) => e.targetType === 'CAPA' && e.targetId === capa.id);

  return {
    ok: true,
    referenceDate: refIso,
    capaId: capa.id,
    recordKind: capa.recordKind,
    jsmKey: capa.jsmKey,
    ari: capa.ari,
    title: capa.title,
    status: capa.status,
    department: capa.department,
    site: capa.site,
    openedDate: capa.openedDate,
    dueDate: capa.dueDate,
    daysUntilDue,
    slaStatus,
    authorId: capa.authorId,
    authorName: capa.authorName,
    qaApproverId: capa.qaApproverId,
    qaApproverName: capa.qaApproverName,
    sodValid,
    rcaMethod: capa.rcaMethod,
    rootCauseSummary: capa.rootCauseSummary,
    containmentAction: capa.containmentAction,
    effectivenessVerified: effectivenessOk,
    effectivenessCheckDate: capa.effectivenessCheckDate,
    rpn,
    impactedSops,
    attestationCount: attestations.length,
    documentHash: computeRecordHash('CAPA', capa),
    readinessScore,
    verdict,
    checks,
    blockers: checks.filter((c) => !c.passed).map((c) => `${c.citation}: ${c.detail}`),
  };
}

/**
 * Aggregate site-wide compliance overview + Teamwork Graph style cross-product entity map.
 */
export function getSiteComplianceOverview(state, options = {}) {
  const refDate = options.referenceDate || DEFAULT_REFERENCE_DATE;
  const refIso = new Date(parseIsoDate(refDate)).toISOString().slice(0, 10);
  const frameworkFilter = options.framework ? String(options.framework).trim().toUpperCase() : null;

  const allSops = state.sops || [];
  const filteredSops = frameworkFilter && Object.prototype.hasOwnProperty.call(FRAMEWORKS, frameworkFilter)
    ? allSops.filter((s) => (s.frameworks || []).includes(frameworkFilter))
    : allSops;

  const sopAudits = filteredSops.map((s) => auditSopCompliance(s, state, refIso));
  const filteredSopIds = new Set(filteredSops.map((s) => s.id));
  const relevantCapas = frameworkFilter
    ? (state.capas || []).filter((c) => (c.affectedSopIds || []).some((id) => filteredSopIds.has(id)))
    : (state.capas || []);
  const capaAudits = relevantCapas.map((c) => evaluateCapaReadiness(c, state, refIso));

  const ledgerVerification = verifyLedgerChain(state.ledger || []);

  // Framework readiness matrix (Object.create(null) to guard prototype keys)
  const fwBuckets = Object.create(null);
  for (const code of Object.keys(FRAMEWORKS)) {
    fwBuckets[code] = { ...FRAMEWORKS[code], totalClauses: 0, passedClauses: 0, sopCount: 0, readinessPct: 100 };
  }
  for (const sa of sopAudits) {
    for (const fw of sa.frameworks || []) {
      if (fwBuckets[fw]) fwBuckets[fw].sopCount += 1;
    }
    for (const cr of sa.clauseResults) {
      const bucket = fwBuckets[cr.framework];
      if (!bucket) continue;
      bucket.totalClauses += 1;
      if (cr.status === 'PASS') bucket.passedClauses += 1;
    }
  }
  const frameworkMatrix = Object.keys(fwBuckets).map((code) => {
    const b = fwBuckets[code];
    b.readinessPct = b.totalClauses > 0 ? Math.round((b.passedClauses / b.totalClauses) * 100) : 100;
    return b;
  });

  const avgSopScore = sopAudits.length > 0
    ? Math.round(sopAudits.reduce((sum, s) => sum + s.score, 0) / sopAudits.length)
    : 100;
  const avgTrainingPct = sopAudits.length > 0
    ? Number((sopAudits.reduce((sum, s) => sum + s.trainingPct, 0) / sopAudits.length).toFixed(1))
    : 100;

  // Cross-product traceability graph (Confluence SOP <-> JSM CAPA <-> Ledger Attestation)
  const graphNodes = [];
  const graphEdges = [];
  for (const sa of sopAudits) {
    graphNodes.push({
      id: sa.sopId,
      kind: 'SOP',
      product: 'Confluence',
      ari: sa.ari,
      label: sa.sopId,
      sublabel: sa.title,
      status: sa.status,
      score: sa.score,
    });
  }
  for (const ca of capaAudits) {
    graphNodes.push({
      id: ca.capaId,
      kind: 'CAPA',
      product: 'Jira Service Management',
      ari: ca.ari,
      label: ca.capaId,
      sublabel: ca.title,
      status: ca.verdict,
      rpn: ca.rpn.score,
    });
    for (const imp of ca.impactedSops) {
      if (filteredSopIds.has(imp.sopId)) {
        graphEdges.push({ from: ca.capaId, to: imp.sopId, relation: 'IMPACTS_SOP' });
      }
    }
  }
  for (const entry of state.ledger || []) {
    const nodeId = `ATT-${entry.seq}`;
    const targetVisible = entry.targetType === 'SOP'
      ? filteredSopIds.has(entry.targetId)
      : capaAudits.some((c) => c.capaId === entry.targetId);
    if (targetVisible) {
      graphNodes.push({
        id: nodeId,
        kind: 'ATTESTATION',
        product: 'Forge KVS Ledger',
        label: `Attest #${entry.seq}`,
        sublabel: `${entry.meaning} — ${entry.signerName}`,
        status: ledgerVerification.valid || (ledgerVerification.brokenAtSeq && entry.seq < ledgerVerification.brokenAtSeq)
          ? 'VERIFIED'
          : 'TAMPERED',
      });
      graphEdges.push({ from: nodeId, to: entry.targetId, relation: 'SEALS_REVISION' });
    }
  }

  return {
    ok: true,
    workspace: state.workspace,
    disclaimer: 'Deterministic GxP compliance assistant using synthetic demonstration data. Does not constitute legal advice.',
    referenceDate: refIso,
    frameworkFilter,
    kpis: {
      overallComplianceScore: avgSopScore,
      totalSops: sopAudits.length,
      compliantSops: sopAudits.filter((s) => s.status === 'COMPLIANT').length,
      reviewRequiredSops: sopAudits.filter((s) => s.status === 'REVIEW_REQUIRED').length,
      nonCompliantSops: sopAudits.filter((s) => s.status === 'NON_COMPLIANT').length,
      overdueReviews: sopAudits.filter((s) => s.reviewStatus === 'OVERDUE').length,
      activeCriticalDrifts: sopAudits.filter((s) => s.driftSummary.verdict === 'CRITICAL_DRIFT').length,
      avgTrainingPct,
      totalCapas: capaAudits.length,
      blockedCapas: capaAudits.filter((c) => c.verdict === 'BLOCKED').length,
      conditionalCapas: capaAudits.filter((c) => c.verdict === 'CONDITIONAL').length,
      readyCapas: capaAudits.filter((c) => c.verdict === 'READY').length,
      sodConflicts: capaAudits.filter((c) => !c.sodValid).length,
      maxRpn: capaAudits.reduce((mx, c) => Math.max(mx, c.rpn.score), 0),
      ledgerEntries: ledgerVerification.entryCount,
      ledgerValid: ledgerVerification.valid,
    },
    frameworkMatrix,
    sopAudits,
    capaAudits,
    ledgerVerification,
    traceabilityGraph: {
      nodes: graphNodes,
      edges: graphEdges,
    },
  };
}

/**
 * Approval-gated JSM CAPA escalation generator.
 * Defaults to dryRun=true; requires explicit approvalConfirmed=true and independent QA reviewer to mutate state.
 */
export function draftCapaEscalation(input, state, referenceDate = DEFAULT_REFERENCE_DATE) {
  const sopId = String(input?.sopId || '').trim();
  const title = String(input?.title || '').trim();
  const initiatorId = String(input?.initiatorId || '').trim();
  const qaReviewerId = String(input?.qaReviewerId || '').trim();
  const dryRun = input?.dryRun !== false;
  const approvalConfirmed = input?.approvalConfirmed === true;

  if (!sopId || !title || !initiatorId || !qaReviewerId) {
    return {
      ok: false,
      error: 'MISSING_REQUIRED_FIELDS',
      message: 'sopId, title, initiatorId, and qaReviewerId are all required.',
    };
  }

  const sop = (state.sops || []).find((s) => s.id === sopId);
  if (!sop) {
    return { ok: false, error: 'SOP_NOT_FOUND', message: `Controlled SOP "${sopId}" was not found.` };
  }

  if (initiatorId.toLowerCase() === qaReviewerId.toLowerCase()) {
    return {
      ok: false,
      error: 'SOD_VIOLATION',
      citation: '21 CFR §11.10(g)',
      message: `Separation of duties violation: initiator "${initiatorId}" cannot also be assigned as independent QA reviewer.`,
    };
  }

  const refIso = new Date(parseIsoDate(referenceDate)).toISOString().slice(0, 10);
  const rpn = computeRpn(input?.severity ?? 8, input?.occurrence ?? 5, input?.detection ?? 6);
  const slaDays = rpn.tier === 'CRITICAL' ? 14 : rpn.tier === 'HIGH' ? 30 : 45;
  const dueDate = new Date(parseIsoDate(refIso) + slaDays * MS_PER_DAY).toISOString().slice(0, 10);
  const effDate = new Date(parseIsoDate(refIso) + (slaDays + 30) * MS_PER_DAY).toISOString().slice(0, 10);

  const nextNum = (state.capas || []).length + 41;
  const newId = `CAPA-2026-${String(nextNum).padStart(3, '0')}`;
  const jsmKey = `QMS-${nextNum + 200}`;

  const drift = detectSopDrift(sop.baselineText, sop.draftText, { sopId: sop.id });
  const draftRecord = {
    id: newId,
    recordKind: 'CAPA',
    jsmKey,
    ari: `ari:cloud:jira:demo-site-01:issue/${jsmKey}`,
    title,
    status: 'Open — Investigation',
    department: sop.department,
    site: sop.site,
    openedDate: refIso,
    dueDate,
    authorId: initiatorId,
    authorName: String(input?.initiatorName || initiatorId),
    qaApproverId: qaReviewerId,
    qaApproverName: String(input?.qaReviewerName || qaReviewerId),
    severity: rpn.severity,
    occurrence: rpn.occurrence,
    detection: rpn.detection,
    affectedSopIds: [sop.id],
    rcaMethod: VALID_RCA_METHODS.includes(input?.rcaMethod) ? input.rcaMethod : '5-Why',
    rootCauseSummary: String(
      input?.rootCauseSummary
      || `Escalated following ${drift.verdict} (${drift.findings.length} finding(s), risk ${drift.riskScore}/100) detected on ${sop.id}.`
    ),
    containmentAction: String(
      input?.containmentAction
      || `Quarantined draft revision ${sop.draftVersion} of ${sop.id}; effective baseline ${sop.effectiveVersion} remains active pending CCB review.`
    ),
    effectivenessVerified: false,
    effectivenessCheckDate: effDate,
  };

  if (dryRun) {
    return {
      ok: true,
      mode: 'DRY_RUN',
      persisted: false,
      requiresHumanApproval: true,
      message: 'Preview only — re-invoke with dryRun=false and approvalConfirmed=true after human review to persist.',
      rpn,
      draftCapa: draftRecord,
    };
  }

  if (!approvalConfirmed) {
    return {
      ok: false,
      error: 'APPROVAL_REQUIRED',
      persisted: false,
      message: 'Write blocked: explicit human confirmation (approvalConfirmed: true) is required to persist a new CAPA escalation.',
      draftCapa: draftRecord,
    };
  }

  state.capas.push(draftRecord);
  return {
    ok: true,
    mode: 'COMMITTED',
    persisted: true,
    message: `Persisted ${newId} (${jsmKey}) linked to ${sop.id} with SLA due ${dueDate}.`,
    rpn,
    capa: draftRecord,
  };
}

/**
 * Append a tamper-evident SHA-256 hash-chained 21 CFR Part 11 inspired electronic attestation.
 * Enforces strict 21 CFR 11.10(g) separation of duties even if approvalConfirmed=true.
 */
export function recordEsignAttestation(input, state, timestampUtc) {
  const targetType = String(input?.targetType || '').trim().toUpperCase();
  const targetId = String(input?.targetId || '').trim();
  const signerId = String(input?.signerId || '').trim();
  const signerName = String(input?.signerName || '').trim();
  const signerRole = String(input?.signerRole || '').trim();
  const meaning = String(input?.meaning || '').trim();
  const rationale = String(input?.rationale || '').trim();
  const approvalConfirmed = input?.approvalConfirmed === true;

  if (!approvalConfirmed) {
    return {
      ok: false,
      error: 'APPROVAL_REQUIRED',
      citation: '21 CFR §11.50(a)',
      message: 'Electronic attestation requires explicit human confirmation (approvalConfirmed: true).',
    };
  }
  if (targetType !== 'SOP' && targetType !== 'CAPA') {
    return { ok: false, error: 'INVALID_TARGET_TYPE', message: 'targetType must be "SOP" or "CAPA".' };
  }
  if (!targetId || !signerId || !signerName || !signerRole || !rationale) {
    return {
      ok: false,
      error: 'MISSING_REQUIRED_FIELDS',
      message: 'targetId, signerId, signerName, signerRole, meaning, and rationale are required.',
    };
  }
  if (!VALID_SIGNATURE_MEANINGS.includes(meaning)) {
    return {
      ok: false,
      error: 'INVALID_MEANING',
      message: `meaning must be one of: ${VALID_SIGNATURE_MEANINGS.join(', ')}.`,
    };
  }

  const target = targetType === 'SOP'
    ? (state.sops || []).find((s) => s.id === targetId)
    : (state.capas || []).find((c) => c.id === targetId);
  if (!target) {
    return { ok: false, error: 'TARGET_NOT_FOUND', message: `${targetType} "${targetId}" was not found.` };
  }

  // Strict 21 CFR 11.10(g) separation of duties for non-authorship meanings
  const requiresIndependence = meaning !== 'Authorship';
  if (requiresIndependence && target.authorId && signerId.toLowerCase() === target.authorId.toLowerCase()) {
    return {
      ok: false,
      error: 'SOD_VIOLATION',
      citation: '21 CFR §11.10(g)',
      message: `Blocked self-sign-off: "${signerId}" authored ${targetId} and cannot execute "${meaning}". An independent reviewer must sign.`,
    };
  }

  // Refuse appending onto an already-tampered chain!
  const currentCheck = verifyLedgerChain(state.ledger || []);
  if (!currentCheck.valid) {
    return {
      ok: false,
      error: 'LEDGER_INTEGRITY_COMPROMISED',
      citation: '21 CFR §11.10(e)',
      message: `Refused to append to compromised ledger: ${currentCheck.reason}`,
      ledgerVerification: currentCheck,
    };
  }

  const prev = state.ledger.length > 0 ? state.ledger[state.ledger.length - 1] : null;
  const entry = buildLedgerEntry(prev, {
    timestampUtc: timestampUtc || `${DEFAULT_REFERENCE_DATE}T14:30:00Z`,
    targetType,
    targetId,
    targetVersion: targetType === 'SOP' ? (target.draftVersion || target.effectiveVersion) : target.status,
    documentHash: computeRecordHash(targetType, target),
    signerId,
    signerName,
    signerRole,
    meaning,
    rationale,
  });

  state.ledger.push(entry);
  return {
    ok: true,
    entry,
    ledgerVerification: verifyLedgerChain(state.ledger),
  };
}

/**
 * Export an inspection-ready audit packet in JSON, Markdown, or formula-safe RFC-4180 CSV.
 */
export function exportAuditBundle(state, format = 'markdown', referenceDate = DEFAULT_REFERENCE_DATE) {
  const fmt = String(format || 'markdown').trim().toLowerCase();
  const overview = getSiteComplianceOverview(state, { referenceDate });

  if (fmt === 'json') {
    const bundle = {
      schema: 'regulens.audit-bundle.v1',
      generatedForDate: overview.referenceDate,
      workspace: overview.workspace,
      disclaimer: overview.disclaimer,
      kpis: overview.kpis,
      ledgerVerification: overview.ledgerVerification,
      frameworkMatrix: overview.frameworkMatrix,
      sops: overview.sopAudits,
      capas: overview.capaAudits,
      ledger: state.ledger || [],
    };
    const content = JSON.stringify(bundle, null, 2);
    return {
      ok: true,
      format: 'json',
      mimeType: 'application/json',
      filename: `regulens-audit-bundle-${overview.referenceDate}.json`,
      sha256: sha256Hex(content),
      content,
      ledgerValid: overview.ledgerVerification.valid,
    };
  }

  if (fmt === 'csv') {
    const header = [
      'RecordType',
      'RecordID',
      'TitleOrMeaning',
      'DepartmentOrRole',
      'StatusOrVerdict',
      'ScoreOrRPN',
      'DueOrTimestamp',
      'DocumentOrEntrySHA256',
      'NotesOrRationale',
    ].map(csvCell).join(',');

    const rows = [header];
    for (const s of overview.sopAudits) {
      rows.push([
        'SOP',
        s.sopId,
        s.title,
        s.department,
        `${s.status} (${s.driftSummary.verdict})`,
        `${s.score}/100`,
        s.nextReviewDate,
        s.documentHash,
        s.blockers.length > 0 ? s.blockers.join(' | ') : 'Inspection-ready',
      ].map(csvCell).join(','));
    }
    for (const c of overview.capaAudits) {
      rows.push([
        c.recordKind,
        c.capaId,
        c.title,
        c.department,
        `${c.verdict} (SLA: ${c.slaStatus})`,
        `RPN ${c.rpn.score} (${c.rpn.tier})`,
        c.dueDate,
        c.documentHash,
        c.blockers.length > 0 ? c.blockers.join(' | ') : 'Ready for CCB closure',
      ].map(csvCell).join(','));
    }
    for (const e of state.ledger || []) {
      rows.push([
        'ATTESTATION',
        `SEQ-${e.seq}:${e.targetId}`,
        `${e.meaning} — ${e.signerName}`,
        e.signerRole,
        overview.ledgerVerification.valid ? 'CHAIN_VALID' : 'CHECK_INTEGRITY',
        e.targetVersion,
        e.timestampUtc,
        e.entryHash,
        e.rationale,
      ].map(csvCell).join(','));
    }

    const content = `${rows.join('\r\n')}\r\n`;
    return {
      ok: true,
      format: 'csv',
      mimeType: 'text/csv;charset=utf-8',
      filename: `regulens-audit-register-${overview.referenceDate}.csv`,
      sha256: sha256Hex(content),
      content,
      ledgerValid: overview.ledgerVerification.valid,
    };
  }

  // Default: Markdown inspection packet
  const lines = [
    `# ReguLens Forge — GxP Inspection Evidence Packet`,
    ``,
    `- **Workspace:** ${overview.workspace.name} (\`${overview.workspace.siteKey}\`${overview.workspace.isSynthetic ? ' — Synthetic Demo Data' : ''})`,
    `- **Reference Date:** ${overview.referenceDate}`,
    `- **Overall SOP Compliance Score:** ${overview.kpis.overallComplianceScore}/100`,
    `- **Active Critical SOP Drifts:** ${overview.kpis.activeCriticalDrifts}`,
    `- **Blocked CAPAs:** ${overview.kpis.blockedCapas} (SoD conflicts: ${overview.kpis.sodConflicts})`,
    `- **Part 11 SHA-256 Ledger Integrity:** ${overview.ledgerVerification.valid ? 'VERIFIED INTACT' : `COMPROMISED at seq #${overview.ledgerVerification.brokenAtSeq}`}`,
    `- **Ledger Head Digest:** \`${overview.ledgerVerification.headHash}\``,
    ``,
    `> *${overview.disclaimer}*`,
    ``,
    `## 1. Regulatory Framework Matrix`,
    ``,
    `| Framework | Jurisdiction | SOPs Covered | Clauses Passed | Readiness |`,
    `| :--- | :--- | ---: | ---: | ---: |`,
    ...overview.frameworkMatrix.map(
      (f) => `| ${f.shortName} | ${f.jurisdiction} | ${f.sopCount} | ${f.passedClauses}/${f.totalClauses} | ${f.readinessPct}% |`
    ),
    ``,
    `## 2. Controlled Confluence SOP Audit Summary`,
    ``,
    `| SOP ID | Title | Eff → Draft | Training | Next Review | Drift Verdict | Score | Status |`,
    `| :--- | :--- | :--- | ---: | :--- | :--- | ---: | :--- |`,
    ...overview.sopAudits.map(
      (s) => `| ${s.sopId} | ${s.title} | v${s.effectiveVersion} → v${s.draftVersion} | ${s.trainingPct}% | ${s.nextReviewDate} (${s.reviewStatus}) | ${s.driftSummary.verdict} | ${s.score} | ${s.status} |`
    ),
    ``,
    `## 3. JSM CAPA / Deviation / Change Control Gate`,
    ``,
    `| Record | JSM Key | Title | RPN (S×O×D) | SoD | SLA | Verdict |`,
    `| :--- | :--- | :--- | :--- | :--- | :--- | :--- |`,
    ...overview.capaAudits.map(
      (c) => `| ${c.capaId} | ${c.jsmKey} | ${c.title} | ${c.rpn.score} (${c.rpn.severity}×${c.rpn.occurrence}×${c.rpn.detection} ${c.rpn.tier}) | ${c.sodValid ? 'PASS' : 'CONFLICT'} | ${c.slaStatus} | ${c.verdict} |`
    ),
    ``,
    `## 4. SHA-256 Electronic Attestation Ledger (21 CFR Part 11 Inspired)`,
    ``,
    `| Seq | UTC Timestamp | Target | Signer & Role | Meaning | Entry SHA-256 (prefix) |`,
    `| ---: | :--- | :--- | :--- | :--- | :--- |`,
    ...(state.ledger || []).map(
      (e) => `| ${e.seq} | ${e.timestampUtc} | ${e.targetType} ${e.targetId} | ${e.signerName} (${e.signerRole}) | ${e.meaning} | \`${e.entryHash.slice(0, 16)}…\` |`
    ),
    ``,
  ];

  const content = lines.join('\n');
  return {
    ok: true,
    format: 'markdown',
    mimeType: 'text/markdown;charset=utf-8',
    filename: `regulens-audit-packet-${overview.referenceDate}.md`,
    sha256: sha256Hex(content),
    content,
    ledgerValid: overview.ledgerVerification.valid,
  };
}

/**
 * Deterministic Rovo Agent query runner executing real ReguLens actions and returning
 * transparent tool-call traces alongside cited findings.
 */
export function runRovoAgentTurn(query, state, referenceDate = DEFAULT_REFERENCE_DATE) {
  const q = String(query || '').trim();
  const lower = q.toLowerCase();
  const trace = [];

  const sopMatch = q.match(/\bSOP-[A-Z]+-\d+\b/i);
  const capaMatch = q.match(/\b(?:CAPA|DEV|CHG)-\d{4}-\d+\b/i);

  if (lower.includes('escalat') || (lower.includes('draft') && lower.includes('capa'))) {
    const targetSop = sopMatch ? sopMatch[0].toUpperCase() : 'SOP-MFG-104';
    const args = {
      sopId: targetSop,
      title: `Investigate unauthorized drift on ${targetSop}`,
      initiatorId: 'u-elena-rostova',
      qaReviewerId: 'u-marcus-chen',
      severity: 9,
      occurrence: 5,
      detection: 7,
      dryRun: true,
    };
    const res = draftCapaEscalation(args, state, referenceDate);
    trace.push({ tool: 'draft-capa-escalation', actionVerb: 'CREATE', args, result: res });
    const answer = res.ok
      ? [
          `**Dry-Run CAPA Escalation Preview (${res.draftCapa.id} / ${res.draftCapa.jsmKey})**`,
          `- **Affected SOP:** ${targetSop} | **Computed RPN:** ${res.rpn.score} (${res.rpn.tier})`,
          `- **Initiator → Independent QA Reviewer:** \`${args.initiatorId}\` → \`${args.qaReviewerId}\` (21 CFR §11.10(g) SoD verified)`,
          `- **Target SLA Due:** ${res.draftCapa.dueDate} | **Effectiveness Check:** ${res.draftCapa.effectivenessCheckDate}`,
          `- **Containment:** ${res.draftCapa.containmentAction}`,
          ``,
          `> Write gate active (\`dryRun: true\`). No state was modified. Confirm explicitly in the CAPA Escalation form or re-run with \`dryRun: false, approvalConfirmed: true\`.`,
        ].join('\n')
      : `Escalation preview blocked (${res.error}): ${res.message}`;
    return { query: q, skillUsed: 'capa-root-cause-reviewer', trace, answer };
  }

  if (lower.includes('export') || lower.includes('ledger') || lower.includes('packet') || lower.includes('bundle') || lower.includes('tamper')) {
    const overview = getSiteComplianceOverview(state, { referenceDate });
    trace.push({ tool: 'get-site-compliance-overview', actionVerb: 'GET', args: { referenceDate }, result: { kpis: overview.kpis, ledgerVerification: overview.ledgerVerification } });
    const fmt = lower.includes('csv') ? 'csv' : lower.includes('json') ? 'json' : 'markdown';
    const exp = exportAuditBundle(state, fmt, referenceDate);
    trace.push({ tool: 'export-audit-bundle', actionVerb: 'GET', args: { format: fmt, referenceDate }, result: { filename: exp.filename, sha256: exp.sha256, bytes: exp.content.length, ledgerValid: exp.ledgerValid } });
    const lv = overview.ledgerVerification;
    const answer = [
      `**Part 11 Evidence Ledger & Inspection Packet (${fmt.toUpperCase()})**`,
      `- **Chain Verification:** ${lv.valid ? `VERIFIED INTACT (${lv.entryCount} entries)` : `ALERT — COMPROMISED at seq #${lv.brokenAtSeq}: ${lv.reason}`}`,
      `- **Head SHA-256:** \`${lv.headHash}\``,
      `- **Export Artifact:** \`${exp.filename}\` (${exp.content.length} bytes, SHA-256 \`${exp.sha256.slice(0, 16)}…\`)`,
      lv.valid
        ? `- Safe to share with QA Director for independent inspection review.`
        : `- **HOLD RELEASE:** Do not submit this packet until the ledger tampering alert at seq #${lv.brokenAtSeq} is investigated under 21 CFR §11.10(e).`,
    ].join('\n');
    return { query: q, skillUsed: 'part11-evidence-bundler', trace, answer };
  }

  if (capaMatch || lower.includes('capa') && !lower.includes('posture') && !lower.includes('overview') && !lower.includes('summarize')) {
    const id = capaMatch ? capaMatch[0].toUpperCase() : 'CAPA-2026-042';
    const capa = (state.capas || []).find((c) => c.id === id);
    const res = evaluateCapaReadiness(capa, state, referenceDate);
    trace.push({ tool: 'evaluate-capa-readiness', actionVerb: 'GET', args: { capaId: id, referenceDate }, result: res });
    const answer = res.ok
      ? [
          `**${res.capaId} (${res.jsmKey}) — Verdict: ${res.verdict}** (${res.readinessScore}% gates passed)`,
          `- **Title:** ${res.title}`,
          `- **ISO 14971 RPN:** **${res.rpn.score}** (${res.rpn.severity}×${res.rpn.occurrence}×${res.rpn.detection} — **${res.rpn.tier}**) | **SLA:** ${res.slaStatus} (due ${res.dueDate}, ${res.daysUntilDue}d)`,
          `- **Separation of Duties (21 CFR §11.10(g)):** ${res.sodValid ? `PASS (${res.authorName} ≠ ${res.qaApproverName})` : `CONFLICT (${res.authorId} assigned as both author & QA approver!)`}`,
          res.blockers.length > 0
            ? `- **Blockers:**\n${res.blockers.map((b) => `  - ${b}`).join('\n')}`
            : `- **Blockers:** None — ready for Change Control Board closure.`,
        ].join('\n')
      : `Could not locate CAPA "${id}". Available records: ${(state.capas || []).map((c) => c.id).join(', ')}.`;
    return { query: q, skillUsed: 'capa-root-cause-reviewer', trace, answer };
  }

  if (sopMatch || lower.includes('drift') || lower.includes('cold') || lower.includes('steril') || lower.includes('sop')) {
    const id = sopMatch ? sopMatch[0].toUpperCase() : 'SOP-MFG-104';
    const sop = (state.sops || []).find((s) => s.id === id);
    const audit = auditSopCompliance(sop, state, referenceDate);
    trace.push({ tool: 'audit-sop-compliance', actionVerb: 'GET', args: { sopId: id, referenceDate }, result: audit });
    if (!sop) {
      return {
        query: q,
        skillUsed: 'sop-drift-auditor',
        trace,
        answer: `SOP "${id}" was not found. Controlled SOPs: ${(state.sops || []).map((s) => s.id).join(', ')}.`,
      };
    }
    const drift = detectSopDrift(sop.baselineText, sop.draftText, {
      sopId: sop.id,
      baselineVersion: sop.effectiveVersion,
      draftVersion: sop.draftVersion,
    });
    trace.push({ tool: 'detect-sop-drift', actionVerb: 'GET', args: { sopId: id }, result: drift });
    const topFindings = drift.findings.slice(0, 5).map(
      (f) => `  - **[${f.severity}] ${f.category}** (${f.citation}): ${f.summary}`
    );
    const answer = [
      `**${audit.sopId} — ${audit.title}**`,
      `- **Compliance Score:** **${audit.score}/100 (${audit.status})** | **Training:** ${audit.trainingPct}% | **Next Review:** ${audit.nextReviewDate} (${audit.reviewStatus})`,
      `- **Draft Drift Verdict:** **${drift.verdict}** (risk ${drift.riskScore}/100, Change Control Required: **${drift.requiresChangeControl ? 'YES' : 'NO'}**)`,
      `- **Baseline → Draft SHA-256:** \`${drift.baselineHash.slice(0, 12)}…\` → \`${drift.draftHash.slice(0, 12)}…\``,
      topFindings.length > 0 ? `- **Key Drift Findings:**\n${topFindings.join('\n')}` : `- **Key Drift Findings:** Working draft matches effective baseline.`,
    ].join('\n');
    return { query: q, skillUsed: 'sop-drift-auditor', trace, answer };
  }

  // Default: portfolio overview
  const overview = getSiteComplianceOverview(state, { referenceDate });
  trace.push({ tool: 'get-site-compliance-overview', actionVerb: 'GET', args: { referenceDate }, result: { kpis: overview.kpis, ledgerVerification: overview.ledgerVerification } });
  const k = overview.kpis;
  const answer = [
    `**${overview.workspace.name} — Site GxP Readiness Overview (${overview.referenceDate})**`,
    `- **Overall SOP Compliance Score:** **${k.overallComplianceScore}/100** (${k.compliantSops} compliant, ${k.reviewRequiredSops} review required, ${k.nonCompliantSops} non-compliant)`,
    `- **Active Alerts:** **${k.activeCriticalDrifts}** critical SOP drift(s), **${k.overdueReviews}** overdue periodic review(s), average training **${k.avgTrainingPct}%**`,
    `- **JSM CAPA Gate:** **${k.blockedCapas}** blocked, **${k.conditionalCapas}** conditional, **${k.readyCapas}** ready | **Max RPN:** ${k.maxRpn} | **SoD conflicts:** ${k.sodConflicts}`,
    `- **Part 11 SHA-256 Ledger:** ${k.ledgerValid ? `VERIFIED INTACT (${k.ledgerEntries} entries)` : `COMPROMISED — inspect immediately!`}`,
    ``,
    `Ask me to inspect \`SOP-MFG-104\`, audit \`CAPA-2026-042\`, draft a CAPA escalation, or export a Markdown/CSV/JSON inspection packet.`,
  ].join('\n');
  return { query: q, skillUsed: 'part11-evidence-bundler', trace, answer };
}
