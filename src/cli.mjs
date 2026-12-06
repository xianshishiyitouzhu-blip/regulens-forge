#!/usr/bin/env node
/**
 * ReguLens Forge — Zero-Dependency CLI Inspector
 *
 * Usage:
 *   node src/cli.mjs overview [--framework ISO_13485] [--json]
 *   node src/cli.mjs audit-sop SOP-MFG-104 [--json]
 *   node src/cli.mjs drift SOP-MFG-104 [--json]
 *   node src/cli.mjs capa CAPA-2026-042 [--json]
 *   node src/cli.mjs verify-ledger
 *   node src/cli.mjs export [markdown|json|csv]
 */

import {
  overviewHandler,
  auditSopHandler,
  detectDriftHandler,
  evaluateCapaHandler,
  exportBundleHandler,
  resolverHandler,
} from './index.js';

function flagValue(args, name) {
  const idx = args.indexOf(name);
  return idx >= 0 && idx + 1 < args.length ? args[idx + 1] : undefined;
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0] || 'overview';
  const asJson = args.includes('--json');
  const refDate = flagValue(args, '--date');

  if (cmd === 'overview') {
    const res = await overviewHandler({ framework: flagValue(args, '--framework'), referenceDate: refDate });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
      return;
    }
    const k = res.kpis;
    console.log(`${res.workspace.name} (${res.referenceDate})`);
    console.log(`SOP Score: ${k.overallComplianceScore}/100 | Compliant: ${k.compliantSops}/${k.totalSops} | Critical Drifts: ${k.activeCriticalDrifts} | Overdue Reviews: ${k.overdueReviews}`);
    console.log(`CAPA Gate: Ready ${k.readyCapas} | Conditional ${k.conditionalCapas} | Blocked ${k.blockedCapas} | SoD Conflicts: ${k.sodConflicts} | Max RPN: ${k.maxRpn}`);
    console.log(`Part 11 SHA-256 Ledger: ${k.ledgerValid ? 'VERIFIED INTACT' : 'COMPROMISED'} (${k.ledgerEntries} entries, head ${res.ledgerVerification.headHash.slice(0, 16)}...)`);
    return;
  }

  if (cmd === 'audit-sop') {
    const sopId = args[1] || 'SOP-MFG-104';
    const res = await auditSopHandler({ sopId, referenceDate: refDate });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'drift') {
    const sopId = args[1] || 'SOP-MFG-104';
    const res = await detectDriftHandler({ sopId });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'capa') {
    const capaId = args[1] || 'CAPA-2026-041';
    const res = await evaluateCapaHandler({ capaId, referenceDate: refDate });
    console.log(JSON.stringify(res, null, 2));
    if (!res.ok) process.exitCode = 1;
    return;
  }

  if (cmd === 'verify-ledger') {
    const res = await resolverHandler({ action: 'verifyLedger' });
    console.log(JSON.stringify(res.ledgerVerification, null, 2));
    if (!res.ledgerVerification.valid) process.exitCode = 1;
    return;
  }

  if (cmd === 'export') {
    const format = args[1] && !args[1].startsWith('--') ? args[1] : 'markdown';
    const res = await exportBundleHandler({ format, referenceDate: refDate });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      process.stdout.write(res.content);
    }
    return;
  }

  console.error(`Unknown command "${cmd}". Expected: overview | audit-sop | drift | capa | verify-ledger | export`);
  process.exitCode = 2;
}

main();
