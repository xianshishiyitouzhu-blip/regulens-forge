import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import { sha256Hex, canonicalJson, GENESIS_HASH } from '../src/core/sha256.mjs';
import { detectSopDrift } from '../src/core/drift.mjs';
import {
  computeRpn,
  csvCell,
  auditSopCompliance,
  evaluateCapaReadiness,
  getSiteComplianceOverview,
  draftCapaEscalation,
  recordEsignAttestation,
  verifyLedgerChain,
  exportAuditBundle,
  runRovoAgentTurn,
} from '../src/core/engine.mjs';
import { createSeedState } from '../src/data/fixtures.mjs';
import {
  resolverHandler,
  onConfluencePageUpdated,
  onJiraIssueUpdated,
} from '../src/index.js';
import { resetWorkspaceState } from '../src/storage.mjs';

test('pure-JS FIPS 180-4 SHA-256 matches Node node:crypto bit-for-bit', () => {
  const vectors = [
    '',
    'abc',
    'abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq',
    'a'.repeat(1000),
    '21 CFR §11.10(e) — 2–8 °C ± 0.5 °C sterile validation 🧬',
    canonicalJson({ z: 1, a: [true, null, -0, { d: 'x', b: 'y' }] }),
  ];
  for (const input of vectors) {
    const expected = crypto.createHash('sha256').update(input, 'utf8').digest('hex');
    assert.equal(sha256Hex(input), expected, `SHA-256 mismatch for length ${input.length}`);
  }
});

test('canonicalJson produces identical output regardless of key insertion order', () => {
  const a = canonicalJson({ b: 2, a: { y: 'hi', x: 1 }, c: undefined });
  const b = canonicalJson({ a: { x: 1, y: 'hi' }, b: 2 });
  assert.equal(a, b);
  assert.equal(a, '{"a":{"x":1,"y":"hi"},"b":2}');
});

test('detectSopDrift flags normative-verb weakening, prohibition flip, tolerance broadening, citation removal & deleted section', () => {
  const state = createSeedState();
  const sop104 = state.sops.find((s) => s.id === 'SOP-MFG-104');
  const res = detectSopDrift(sop104.baselineText, sop104.draftText, { sopId: sop104.id });

  assert.equal(res.verdict, 'CRITICAL_DRIFT');
  assert.equal(res.requiresChangeControl, true);
  assert.ok(res.riskScore >= 80, `Expected high risk score, got ${res.riskScore}`);

  const categories = new Set(res.findings.map((f) => f.category));
  assert.ok(categories.has('PROHIBITION_FLIP'), 'Must detect SHALL NOT -> MAY flip');
  assert.ok(categories.has('NORMATIVE_VERB_WEAKENED'), 'Must detect SHALL/MUST -> SHOULD/MAY weakening');
  assert.ok(categories.has('TOLERANCE_BROADENED'), 'Must detect 2-8 °C -> 2-15 °C broadening');
  assert.ok(categories.has('THRESHOLD_MODIFIED'), 'Must detect <= 15 min -> <= 60 min shift');
  assert.ok(categories.has('CITATION_REMOVED'), 'Must detect removed Annex 11 §12 citation');
  assert.ok(categories.has('SECTION_DELETED'), 'Must detect removed Section 4 heading');
  assert.ok(res.removedCitations.some((c) => /Annex 11/i.test(c)));
});

test('detectSopDrift returns NO_DRIFT for identical SOP and MINOR_DRIFT for purely editorial clarification', () => {
  const state = createSeedState();
  const ster = state.sops.find((s) => s.id === 'SOP-STER-201');
  const clean = detectSopDrift(ster.baselineText, ster.draftText, { sopId: ster.id });
  assert.equal(clean.verdict, 'NO_DRIFT');
  assert.equal(clean.identical, true);
  assert.equal(clean.requiresChangeControl, false);
  assert.equal(clean.findings.length, 0);

  const sec = state.sops.find((s) => s.id === 'SOP-SEC-508');
  const editorial = detectSopDrift(sec.baselineText, sec.draftText, { sopId: sec.id });
  assert.equal(editorial.verdict, 'MINOR_DRIFT');
  assert.equal(editorial.requiresChangeControl, false);
  assert.equal(editorial.findings[0].category, 'EDITORIAL_CHANGE');
});

test('detectSopDrift detects ± setpoint tolerance broadening and mandatory clause deletion', () => {
  const base = '2.1 Autoclave MUST hold 121.0 ± 0.5 °C for >= 15 min.\n2.2 Alarms SHALL alert QA immediately.';
  const draft = '2.1 Autoclave MUST hold 121.0 ± 2.0 °C for >= 10 min.';
  const res = detectSopDrift(base, draft);
  const cats = new Set(res.findings.map((f) => f.category));
  assert.ok(cats.has('TOLERANCE_BROADENED'));
  assert.ok(cats.has('THRESHOLD_MODIFIED'));
  assert.ok(cats.has('MANDATORY_CLAUSE_DELETED'));
  assert.equal(res.verdict, 'CRITICAL_DRIFT');
});

test('computeRpn follows ISO 14971 tier thresholds and clamps out-of-range inputs', () => {
  assert.deepEqual(computeRpn(8, 6, 7), { severity: 8, occurrence: 6, detection: 7, score: 336, tier: 'CRITICAL' });
  assert.equal(computeRpn(8, 4, 5).tier, 'HIGH');
  assert.equal(computeRpn(6, 3, 4).tier, 'MODERATE');
  assert.equal(computeRpn(3, 3, 4).tier, 'LOW');
  assert.equal(computeRpn(99, -5, 10).score, 100);
});

test('auditSopCompliance evaluates compliant, overdue, training-gap, and critical-drift SOPs accurately', () => {
  const state = createSeedState();
  const byId = (id) => auditSopCompliance(state.sops.find((s) => s.id === id), state, '2026-12-06');

  const mfg = byId('SOP-MFG-104');
  assert.equal(mfg.status, 'NON_COMPLIANT');
  assert.equal(mfg.driftSummary.verdict, 'CRITICAL_DRIFT');
  assert.ok(mfg.score <= 58);

  const it = byId('SOP-IT-302');
  assert.equal(it.reviewStatus, 'OVERDUE');
  assert.equal(it.status, 'NON_COMPLIANT');

  const qa = byId('SOP-QA-405');
  assert.equal(qa.trainingPct, 84);
  assert.equal(qa.trainingStatus, 'FAIL');
  assert.equal(qa.reviewStatus, 'DUE_SOON');

  const ster = byId('SOP-STER-201');
  assert.equal(ster.status, 'COMPLIANT');
  assert.equal(ster.score, 100);
});

test('evaluateCapaReadiness detects CAPA-2026-042 21 CFR 11.10(g) SoD conflict and CAPA-2026-043 READY status', () => {
  const state = createSeedState();
  const c41 = evaluateCapaReadiness(state.capas.find((c) => c.id === 'CAPA-2026-041'), state, '2026-12-06');
  assert.equal(c41.verdict, 'BLOCKED');
  assert.equal(c41.rpn.score, 336);
  assert.equal(c41.rpn.tier, 'CRITICAL');

  const c42 = evaluateCapaReadiness(state.capas.find((c) => c.id === 'CAPA-2026-042'), state, '2026-12-06');
  assert.equal(c42.sodValid, false);
  assert.equal(c42.verdict, 'BLOCKED');

  const c43 = evaluateCapaReadiness(state.capas.find((c) => c.id === 'CAPA-2026-043'), state, '2026-12-06');
  assert.equal(c43.sodValid, true);
  assert.equal(c43.verdict, 'READY');
  assert.equal(c43.readinessScore, 100);
});

test('draftCapaEscalation enforces dryRun default, approvalConfirmed gate, and SoD check', () => {
  const state = createSeedState();
  const beforeCount = state.capas.length;

  const sodFail = draftCapaEscalation({
    sopId: 'SOP-MFG-104',
    title: 'Self-review attempt',
    initiatorId: 'u-elena-rostova',
    qaReviewerId: 'u-elena-rostova',
    dryRun: false,
    approvalConfirmed: true,
  }, state, '2026-12-06');
  assert.equal(sodFail.ok, false);
  assert.equal(sodFail.error, 'SOD_VIOLATION');
  assert.equal(state.capas.length, beforeCount);

  const preview = draftCapaEscalation({
    sopId: 'SOP-MFG-104',
    title: 'Preview escalation',
    initiatorId: 'u-elena-rostova',
    qaReviewerId: 'u-marcus-chen',
  }, state, '2026-12-06');
  assert.equal(preview.ok, true);
  assert.equal(preview.mode, 'DRY_RUN');
  assert.equal(preview.persisted, false);
  assert.equal(state.capas.length, beforeCount);

  const unconfirmed = draftCapaEscalation({
    sopId: 'SOP-MFG-104',
    title: 'Missing confirmation',
    initiatorId: 'u-elena-rostova',
    qaReviewerId: 'u-marcus-chen',
    dryRun: false,
    approvalConfirmed: false,
  }, state, '2026-12-06');
  assert.equal(unconfirmed.ok, false);
  assert.equal(unconfirmed.error, 'APPROVAL_REQUIRED');
  assert.equal(state.capas.length, beforeCount);

  const committed = draftCapaEscalation({
    sopId: 'SOP-MFG-104',
    title: 'Approved escalation for cold-chain drift',
    initiatorId: 'u-elena-rostova',
    qaReviewerId: 'u-marcus-chen',
    severity: 9,
    occurrence: 5,
    detection: 7,
    dryRun: false,
    approvalConfirmed: true,
  }, state, '2026-12-06');
  assert.equal(committed.ok, true);
  assert.equal(committed.persisted, true);
  assert.equal(state.capas.length, beforeCount + 1);
  assert.equal(committed.rpn.score, 315);
});

test('SHA-256 ledger enforces 21 CFR 11.10(g) SoD, verifies intact chain, and pinpoints 1-byte tampering', () => {
  const state = createSeedState();
  const initialCheck = verifyLedgerChain(state.ledger);
  assert.equal(initialCheck.valid, true);
  assert.equal(initialCheck.entryCount, 4);
  assert.equal(state.ledger[0].prevHash, GENESIS_HASH);

  // Author self-review blocked even with approvalConfirmed=true
  const selfSign = recordEsignAttestation({
    targetType: 'SOP',
    targetId: 'SOP-MFG-104',
    signerId: 'u-liam-patel',
    signerName: 'Liam Patel',
    signerRole: 'SOP Author',
    meaning: 'Independent QA Review',
    rationale: 'Attempting self approval',
    approvalConfirmed: true,
  }, state, '2026-12-06T12:00:00Z');
  assert.equal(selfSign.ok, false);
  assert.equal(selfSign.error, 'SOD_VIOLATION');

  // Independent signer succeeds
  const validSign = recordEsignAttestation({
    targetType: 'SOP',
    targetId: 'SOP-IT-302',
    signerId: 'u-marcus-chen',
    signerName: 'Dr. Marcus Chen',
    signerRole: 'VP Quality Assurance',
    meaning: 'Independent QA Review',
    rationale: 'Initiated overdue annual review verification.',
    approvalConfirmed: true,
  }, state, '2026-12-06T12:05:00Z');
  assert.equal(validSign.ok, true);
  assert.equal(validSign.entry.seq, 5);
  assert.equal(validSign.ledgerVerification.valid, true);

  // Simulate 1-byte tamper on entry #2
  state.ledger[1].rationale += '!';
  const broken = verifyLedgerChain(state.ledger);
  assert.equal(broken.valid, false);
  assert.equal(broken.brokenAtSeq, 2);

  // Refuses appending to a compromised ledger
  const appendBlocked = recordEsignAttestation({
    targetType: 'SOP',
    targetId: 'SOP-STER-201',
    signerId: 'u-marcus-chen',
    signerName: 'Dr. Marcus Chen',
    signerRole: 'VP QA',
    meaning: 'Independent QA Review',
    rationale: 'Should be rejected due to tampered history.',
    approvalConfirmed: true,
  }, state, '2026-12-06T12:10:00Z');
  assert.equal(appendBlocked.ok, false);
  assert.equal(appendBlocked.error, 'LEDGER_INTEGRITY_COMPROMISED');
});

test('CSV export neutralizes spreadsheet formula injection prefixes (=, +, -, @, tab, CR)', () => {
  assert.equal(csvCell('=cmd|"/C calc"!A0'), '"\'=cmd|""/C calc""!A0"');
  assert.equal(csvCell('+SUM(A1:A2)'), '"\'+SUM(A1:A2)"');
  assert.equal(csvCell('-1+1'), '"\'-1+1"');
  assert.equal(csvCell('@HYPERLINK("http://evil")'), '"\'@HYPERLINK(""http://evil"")"');
  assert.equal(csvCell('normal text'), '"normal text"');

  const state = createSeedState();
  state.sops[0].title = '=2+2 Injection Test';
  const csvBundle = exportAuditBundle(state, 'csv', '2026-12-06');
  assert.equal(csvBundle.ok, true);
  assert.ok(csvBundle.content.includes('"\'=2+2 Injection Test"'));

  const jsonBundle = exportAuditBundle(state, 'json', '2026-12-06');
  assert.equal(JSON.parse(jsonBundle.content).schema, 'regulens.audit-bundle.v1');

  const mdBundle = exportAuditBundle(state, 'markdown', '2026-12-06');
  assert.ok(mdBundle.content.includes('VERIFIED INTACT'));
});

test('Forge resolver, Rovo agent turns, and Confluence/Jira triggers operate end-to-end', async () => {
  process.env.REGULENS_USE_MEMORY_STORE = '1';
  await resetWorkspaceState();

  const ov = await resolverHandler({ call: { functionKey: 'getOverview', payload: { framework: 'FDA_QMSR' } } });
  assert.equal(ov.ok, true);
  assert.equal(ov.frameworkFilter, 'FDA_QMSR');
  assert.ok(ov.traceabilityGraph.nodes.length > 0);

  const pageTrig = await onConfluencePageUpdated({
    page: { id: '49201855' },
    draftText: '2.1 Saturated steam exposure MAY maintain 121.0 ± 3.0 °C for >= 8 min.',
  });
  assert.equal(pageTrig.ok, true);
  assert.equal(pageTrig.handled, true);
  assert.equal(pageTrig.triggerRecord.verdict, 'CRITICAL_DRIFT');

  const jiraTrig = await onJiraIssueUpdated({
    issue: { key: 'QMS-242' },
    qaApproverId: 'u-marcus-chen',
    qaApproverName: 'Dr. Marcus Chen',
  });
  assert.equal(jiraTrig.ok, true);
  assert.equal(jiraTrig.readiness.sodValid, true);

  const state = createSeedState();
  const agentTurn = runRovoAgentTurn('Check SOP-MFG-104 for drift', state, '2026-12-06');
  assert.equal(agentTurn.skillUsed, 'sop-drift-auditor');
  assert.equal(agentTurn.trace.length, 2);
  assert.ok(agentTurn.answer.includes('CRITICAL_DRIFT'));

  const unknown = await resolverHandler({ action: '__proto__' });
  assert.equal(unknown.ok, false);
  assert.equal(unknown.error, 'UNKNOWN_RESOLVER_ACTION');

  await resetWorkspaceState();
});

test('getSiteComplianceOverview rejects unknown framework filters safely without prototype pollution', () => {
  const state = createSeedState();
  const ov = getSiteComplianceOverview(state, { framework: 'constructor', referenceDate: '2026-12-06' });
  assert.equal(ov.ok, true);
  assert.equal(ov.sopAudits.length, state.sops.length);
});
