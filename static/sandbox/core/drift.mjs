/**
 * Deterministic GxP Standard Operating Procedure (SOP) Drift Detector.
 *
 * Identifies regulatory-significant edits between an effective baseline SOP
 * and a candidate working draft:
 *   1. Normative-verb weakening (e.g., SHALL/MUST -> SHOULD/MAY/OPTIONAL)
 *   2. Prohibition polarity flips (SHALL NOT / MUST NOT <-> SHALL / MAY)
 *   3. Numerical tolerance & environmental threshold shifts (temperature ranges,
 *      sterilization hold times, ± bands, percentages, ISO classes, response SLAs)
 *   4. Regulatory citation removals (21 CFR, ISO 13485, EU MDR, 45 CFR, Annex 11)
 *   5. Controlled section heading deletions
 */

import { sha256Hex } from './sha256.mjs';

const MODAL_PATTERNS = [
  { regex: /\b(?:SHALL\s+NOT|MUST\s+NOT)\b/gi, label: 'SHALL NOT / MUST NOT', tier: 4, negated: true },
  { regex: /\b(?:SHALL|MUST|REQUIRED|MANDATORY)\b/gi, label: 'SHALL / MUST', tier: 3, negated: false },
  { regex: /\b(?:SHOULD\s+NOT)\b/gi, label: 'SHOULD NOT', tier: 2, negated: true },
  { regex: /\b(?:SHOULD|RECOMMENDED)\b/gi, label: 'SHOULD', tier: 2, negated: false },
  { regex: /\b(?:MAY|OPTIONAL|CAN|AT\s+DISCRETION)\b/gi, label: 'MAY / OPTIONAL', tier: 1, negated: false },
];

const CITATION_REGEX = /\b(?:21\s+CFR\s+(?:Part\s+)?\d+(?:\.\d+(?:\([a-z0-9]+\))*)?|45\s+CFR\s+§?\d+\.\d+(?:\([a-z0-9]+\))*|ISO\s+\d{4,5}(?::\d{4})?(?:\s*§?\s*\d+(?:\.\d+)*)?|EU\s+MDR\s+(?:Art\.?\s*\d+(?:\(\d+\))?|Annex\s+[IVX]+(?:\s*§?\s*\d+)?)|Annex\s+11\s*§?\s*\d+|ICH\s+Q\d+)\b/gi;

const UNIT_ALT = '(?:°C|°F|min|minutes|hr|hrs|hours|day|days|%|kPa|bar|mL|mg|µm|um|ppm|CFU|pH|RPM|dB)';
const RANGE_REGEX = new RegExp(`(-?\\d+(?:\\.\\d+)?)\\s*(?:-|–|to)\\s*(-?\\d+(?:\\.\\d+)?)\\s*(${UNIT_ALT})`, 'gi');
const PM_REGEX = new RegExp(`(-?\\d+(?:\\.\\d+)?)\\s*±\\s*(\\d+(?:\\.\\d+)?)\\s*(${UNIT_ALT})`, 'gi');
const SCALAR_REGEX = new RegExp(`(<=|>=|<|>|≤|≥)?\\s*(-?\\d+(?:\\.\\d+)?)\\s*(${UNIT_ALT})`, 'gi');

function normalizeLines(text) {
  return String(text || '')
    .replace(/\r\n/g, '\n')
    .replace(/\r/g, '\n')
    .split('\n');
}

function normalizeUnit(unit) {
  const u = unit.toLowerCase();
  if (u === 'minutes' || u === 'min') return 'min';
  if (u === 'hours' || u === 'hrs' || u === 'hr') return 'hr';
  if (u === 'days' || u === 'day') return 'day';
  if (u === 'um' || u === 'µm') return 'µm';
  return unit;
}

function tokenSimilarity(a, b) {
  const ta = new Set(a.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(/\s+/).filter(Boolean));
  const tb = new Set(b.toLowerCase().replace(/[^a-z0-9]+/g, ' ').trim().split(/\s+/).filter(Boolean));
  if (ta.size === 0 && tb.size === 0) return 1;
  if (ta.size === 0 || tb.size === 0) return 0;
  let overlap = 0;
  for (const tok of ta) {
    if (tb.has(tok)) overlap += 1;
  }
  return (2 * overlap) / (ta.size + tb.size);
}

/**
 * Extract strongest modal verb metadata from a single requirement line.
 */
function inspectModal(line) {
  const hits = [];
  let masked = line;
  for (const spec of MODAL_PATTERNS) {
    const matches = masked.match(spec.regex);
    if (matches && matches.length > 0) {
      for (const m of matches) {
        hits.push({ raw: m.toUpperCase().replace(/\s+/g, ' '), tier: spec.tier, negated: spec.negated });
      }
      masked = masked.replace(spec.regex, ' ___ ');
    }
  }
  if (hits.length === 0) return null;
  hits.sort((x, y) => y.tier - x.tier);
  return hits[0];
}

function extractCitations(text) {
  const found = new Map();
  const matches = String(text || '').match(CITATION_REGEX) || [];
  for (const m of matches) {
    const norm = m.replace(/\s+/g, ' ').trim();
    const key = norm.toLowerCase();
    if (!found.has(key)) {
      found.set(key, norm);
    }
  }
  return found;
}

function extractHeadings(lines) {
  const headings = [];
  for (let i = 0; i < lines.length; i += 1) {
    const t = lines[i].trim();
    const mdHeading = t.match(/^#{1,4}\s+(.+)$/);
    if (mdHeading && t.length <= 120) {
      headings.push({ line: i + 1, raw: t, title: mdHeading[1].trim().toLowerCase() });
      continue;
    }
    const plainHeading = t.match(/^(\d+(?:\.\d+)*)\.?\s+([A-Z][^.!?]{2,72})$/);
    if (plainHeading && !inspectModal(t) && t.split(/\s+/).length <= 10) {
      headings.push({ line: i + 1, raw: t, title: plainHeading[2].trim().toLowerCase() });
    }
  }
  return headings;
}

function extractMeasurements(line) {
  const ranges = [];
  let work = line;
  work = work.replace(RANGE_REGEX, (_, lo, hi, unit) => {
    const u = normalizeUnit(unit);
    const a = Number(lo);
    const b = Number(hi);
    ranges.push({ kind: 'range', lo: Math.min(a, b), hi: Math.max(a, b), span: Math.abs(b - a), unit: u, raw: `${lo}–${hi} ${u}` });
    return ' __RNG__ ';
  });
  work = work.replace(PM_REGEX, (_, mid, tol, unit) => {
    const u = normalizeUnit(unit);
    ranges.push({ kind: 'pm', mid: Number(mid), tol: Number(tol), unit: u, raw: `${mid} ± ${tol} ${u}` });
    return ' __PM__ ';
  });
  const scalars = [];
  work.replace(SCALAR_REGEX, (_, op, val, unit) => {
    const u = normalizeUnit(unit);
    scalars.push({ kind: 'scalar', op: op || '=', value: Number(val), unit: u, raw: `${op ? `${op} ` : ''}${val} ${u}` });
    return '';
  });
  return { ranges, scalars };
}

/**
 * Simple LCS line diff returning matched/removed/added operations.
 */
function diffLines(baseLines, draftLines) {
  const n = baseLines.length;
  const m = draftLines.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));

  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (baseLines[i].trim() === draftLines[j].trim()) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (baseLines[i].trim() === draftLines[j].trim()) {
      ops.push({ type: 'equal', baseLine: i + 1, draftLine: j + 1, text: draftLines[j] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      ops.push({ type: 'remove', baseLine: i + 1, text: baseLines[i] });
      i += 1;
    } else {
      ops.push({ type: 'add', draftLine: j + 1, text: draftLines[j] });
      j += 1;
    }
  }
  while (i < n) {
    ops.push({ type: 'remove', baseLine: i + 1, text: baseLines[i] });
    i += 1;
  }
  while (j < m) {
    ops.push({ type: 'add', draftLine: j + 1, text: draftLines[j] });
    j += 1;
  }
  return ops;
}

function pairChangedBlocks(ops) {
  const pairs = [];
  let idx = 0;
  while (idx < ops.length) {
    if (ops[idx].type === 'equal') {
      idx += 1;
      continue;
    }
    const removed = [];
    const added = [];
    while (idx < ops.length && ops[idx].type !== 'equal') {
      if (ops[idx].type === 'remove' && ops[idx].text.trim().length > 0) removed.push(ops[idx]);
      if (ops[idx].type === 'add' && ops[idx].text.trim().length > 0) added.push(ops[idx]);
      idx += 1;
    }
    const usedAdd = new Set();
    for (const r of removed) {
      let bestIdx = -1;
      let bestScore = 0;
      for (let aIdx = 0; aIdx < added.length; aIdx += 1) {
        if (usedAdd.has(aIdx)) continue;
        const sim = tokenSimilarity(r.text, added[aIdx].text);
        if (sim > bestScore) {
          bestScore = sim;
          bestIdx = aIdx;
        }
      }
      if (bestIdx >= 0 && bestScore >= 0.30) {
        usedAdd.add(bestIdx);
        pairs.push({ kind: 'modified', before: r, after: added[bestIdx], similarity: Number(bestScore.toFixed(2)) });
      } else {
        pairs.push({ kind: 'deleted', before: r, after: null, similarity: 0 });
      }
    }
    for (let aIdx = 0; aIdx < added.length; aIdx += 1) {
      if (!usedAdd.has(aIdx)) {
        pairs.push({ kind: 'inserted', before: null, after: added[aIdx], similarity: 0 });
      }
    }
  }
  return pairs;
}

const SEVERITY_WEIGHT = {
  CRITICAL: 30,
  HIGH: 20,
  MEDIUM: 10,
  LOW: 4,
};

/**
 * Compare baseline effective SOP text against candidate draft text.
 * @param {string} baselineText
 * @param {string} draftText
 * @param {{ sopId?: string, baselineVersion?: string, draftVersion?: string }} [meta]
 */
export function detectSopDrift(baselineText, draftText, meta = {}) {
  const baseStr = String(baselineText || '');
  const draftStr = String(draftText || '');
  const baselineHash = sha256Hex(baseStr);
  const draftHash = sha256Hex(draftStr);

  const baseLines = normalizeLines(baseStr);
  const draftLines = normalizeLines(draftStr);
  const ops = diffLines(baseLines, draftLines);
  const changes = pairChangedBlocks(ops);
  const findings = [];

  for (const ch of changes) {
    if (ch.kind === 'modified') {
      const beforeModal = inspectModal(ch.before.text);
      const afterModal = inspectModal(ch.after.text);

      if (beforeModal && afterModal && beforeModal.negated && !afterModal.negated) {
        findings.push({
          id: `DRIFT-POL-${ch.before.baseLine}`,
          category: 'PROHIBITION_FLIP',
          severity: 'CRITICAL',
          baseLine: ch.before.baseLine,
          draftLine: ch.after.draftLine,
          summary: `Prohibition weakened or reversed: "${beforeModal.raw}" changed to "${afterModal.raw}".`,
          before: ch.before.text.trim(),
          after: ch.after.text.trim(),
          citation: 'ISO 13485 §4.2.4 / 21 CFR Part 820 QMSR',
        });
      } else if (beforeModal && (!afterModal || afterModal.tier < beforeModal.tier)) {
        const droppedTo = afterModal ? afterModal.raw : 'NO MANDATORY VERB';
        const isCritical = beforeModal.tier >= 3 && (!afterModal || afterModal.tier <= 1);
        findings.push({
          id: `DRIFT-VERB-${ch.before.baseLine}`,
          category: 'NORMATIVE_VERB_WEAKENED',
          severity: isCritical ? 'CRITICAL' : 'HIGH',
          baseLine: ch.before.baseLine,
          draftLine: ch.after.draftLine,
          summary: `Normative language weakened from "${beforeModal.raw}" to "${droppedTo}".`,
          before: ch.before.text.trim(),
          after: ch.after.text.trim(),
          citation: 'ISO 13485 §4.2.4 / FDA QMSR Document Control',
        });
      }

      const bm = extractMeasurements(ch.before.text);
      const am = extractMeasurements(ch.after.text);

      for (const br of bm.ranges) {
        const match = am.ranges.find((ar) => ar.kind === br.kind && ar.unit === br.unit);
        if (!match) {
          findings.push({
            id: `DRIFT-TOL-RM-${ch.before.baseLine}-${br.unit}`,
            category: 'TOLERANCE_REMOVED',
            severity: 'CRITICAL',
            baseLine: ch.before.baseLine,
            draftLine: ch.after.draftLine,
            summary: `Controlled tolerance specification "${br.raw}" removed from requirement.`,
            before: ch.before.text.trim(),
            after: ch.after.text.trim(),
            citation: 'ISO 13485 §7.5.1 / EU GMP Annex 11 §12',
          });
        } else if (br.kind === 'range' && (match.lo !== br.lo || match.hi !== br.hi)) {
          const broadened = match.span > br.span;
          findings.push({
            id: `DRIFT-TOL-${ch.before.baseLine}-${br.unit}`,
            category: broadened ? 'TOLERANCE_BROADENED' : 'TOLERANCE_SHIFTED',
            severity: broadened ? 'CRITICAL' : 'MEDIUM',
            baseLine: ch.before.baseLine,
            draftLine: ch.after.draftLine,
            summary: broadened
              ? `Acceptance band broadened from "${br.raw}" (span ${br.span} ${br.unit}) to "${match.raw}" (span ${match.span} ${match.unit}).`
              : `Acceptance band modified from "${br.raw}" to "${match.raw}" — verify re-validation impact.`,
            before: ch.before.text.trim(),
            after: ch.after.text.trim(),
            citation: 'ISO 13485 §7.5.6 Process Validation',
          });
        } else if (br.kind === 'pm' && (match.mid !== br.mid || match.tol !== br.tol)) {
          const broadened = match.tol > br.tol;
          findings.push({
            id: `DRIFT-PM-${ch.before.baseLine}-${br.unit}`,
            category: broadened ? 'TOLERANCE_BROADENED' : 'TOLERANCE_SHIFTED',
            severity: broadened ? 'CRITICAL' : 'HIGH',
            baseLine: ch.before.baseLine,
            draftLine: ch.after.draftLine,
            summary: `Setpoint tolerance changed from "${br.raw}" to "${match.raw}".`,
            before: ch.before.text.trim(),
            after: ch.after.text.trim(),
            citation: 'ISO 13485 §7.5.6 Process Validation',
          });
        }
      }

      for (const bs of bm.scalars) {
        const match = am.scalars.find((as) => as.unit === bs.unit);
        if (match && (match.value !== bs.value || match.op !== bs.op)) {
          const isUpperBoundRelaxed = (bs.op === '<=' || bs.op === '<' || bs.op === '≤') && match.value > bs.value;
          const isLowerBoundRelaxed = (bs.op === '>=' || bs.op === '>' || bs.op === '≥') && match.value < bs.value;
          const isTimeShortened = (bs.unit === 'min') && match.value < bs.value;
          const isPctLowered = bs.unit === '%' && match.value < bs.value;
          const isCritical = isUpperBoundRelaxed || isLowerBoundRelaxed || isTimeShortened || isPctLowered;
          findings.push({
            id: `DRIFT-NUM-${ch.before.baseLine}-${bs.unit}`,
            category: 'THRESHOLD_MODIFIED',
            severity: isCritical ? 'HIGH' : 'MEDIUM',
            baseLine: ch.before.baseLine,
            draftLine: ch.after.draftLine,
            summary: `Numeric threshold changed from "${bs.raw}" to "${match.raw}".`,
            before: ch.before.text.trim(),
            after: ch.after.text.trim(),
            citation: 'ISO 13485 §7.5.1 / 21 CFR §820.35',
          });
        }
      }
    } else if (ch.kind === 'deleted') {
      const m = inspectModal(ch.before.text);
      if (m && m.tier >= 3) {
        findings.push({
          id: `DRIFT-DEL-${ch.before.baseLine}`,
          category: 'MANDATORY_CLAUSE_DELETED',
          severity: 'CRITICAL',
          baseLine: ch.before.baseLine,
          draftLine: null,
          summary: `Mandatory "${m.raw}" requirement deleted without replacement.`,
          before: ch.before.text.trim(),
          after: null,
          citation: 'ISO 13485 §4.2.4 Document Change Control',
        });
      }
    }
  }

  // Regulatory citation removal detection
  const baseCites = extractCitations(baseStr);
  const draftCites = extractCitations(draftStr);
  const removedCitations = [];
  const addedCitations = [];
  for (const [k, label] of baseCites.entries()) {
    if (!draftCites.has(k)) {
      removedCitations.push(label);
      findings.push({
        id: `DRIFT-CITE-${removedCitations.length}`,
        category: 'CITATION_REMOVED',
        severity: 'HIGH',
        baseLine: null,
        draftLine: null,
        summary: `Regulatory citation "${label}" present in effective baseline was removed from draft.`,
        before: label,
        after: null,
        citation: label,
      });
    }
  }
  for (const [k, label] of draftCites.entries()) {
    if (!baseCites.has(k)) {
      addedCitations.push(label);
    }
  }

  // Controlled heading deletion detection
  const baseHeadings = extractHeadings(baseLines);
  const draftHeadingSet = new Set(extractHeadings(draftLines).map((h) => h.title));
  for (const bh of baseHeadings) {
    if (!draftHeadingSet.has(bh.title)) {
      findings.push({
        id: `DRIFT-SEC-${bh.line}`,
        category: 'SECTION_DELETED',
        severity: 'HIGH',
        baseLine: bh.line,
        draftLine: null,
        summary: `Controlled section heading "${bh.raw}" was removed or renamed without mapping.`,
        before: bh.raw,
        after: null,
        citation: 'ISO 13485 §4.2.4',
      });
    }
  }

  // Minor non-regulatory editorial edits
  if (findings.length === 0 && baselineHash !== draftHash && changes.length > 0) {
    findings.push({
      id: 'DRIFT-EDIT-1',
      category: 'EDITORIAL_CHANGE',
      severity: 'LOW',
      baseLine: changes[0].before ? changes[0].before.baseLine : null,
      draftLine: changes[0].after ? changes[0].after.draftLine : null,
      summary: `${changes.length} editorial line change(s) detected with no normative-verb, tolerance, or citation degradation.`,
      before: changes[0].before ? changes[0].before.text.trim() : null,
      after: changes[0].after ? changes[0].after.text.trim() : null,
      citation: 'ISO 13485 §4.2.4',
    });
  }

  const rawScore = findings.reduce((sum, f) => sum + (SEVERITY_WEIGHT[f.severity] || 0), 0);
  const riskScore = Math.min(100, rawScore);

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 };
  for (const f of findings) {
    if (Object.prototype.hasOwnProperty.call(counts, f.severity)) {
      counts[f.severity] += 1;
    }
  }

  let verdict = 'NO_DRIFT';
  if (counts.CRITICAL > 0 || riskScore >= 50) {
    verdict = 'CRITICAL_DRIFT';
  } else if (counts.HIGH > 0 || riskScore >= 20) {
    verdict = 'MAJOR_DRIFT';
  } else if (counts.MEDIUM > 0 || counts.LOW > 0) {
    verdict = 'MINOR_DRIFT';
  }

  const requiresChangeControl = verdict === 'CRITICAL_DRIFT' || verdict === 'MAJOR_DRIFT';

  return {
    sopId: meta.sopId || 'INLINE-COMPARISON',
    baselineVersion: meta.baselineVersion || 'effective',
    draftVersion: meta.draftVersion || 'working-draft',
    baselineHash,
    draftHash,
    identical: baselineHash === draftHash,
    verdict,
    riskScore,
    requiresChangeControl,
    summaryCounts: counts,
    changedBlockCount: changes.length,
    removedCitations,
    addedCitations,
    findings,
    diffPreview: ops.filter((o) => o.type !== 'equal').slice(0, 40),
  };
}
