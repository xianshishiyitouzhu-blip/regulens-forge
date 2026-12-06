/**
 * ReguLens Forge — Interactive Custom UI / GitHub Pages Sandbox
 *
 * Imports the exact byte-for-byte deterministic ESM compliance engine and
 * FIPS 180-4 SHA-256 ledger synced from `src/core/` and `src/data/`.
 * All HTML interpolations are strictly escaped to prevent XSS.
 */

import { FRAMEWORKS, DEFAULT_REFERENCE_DATE } from './core/regulations.mjs';
import { detectSopDrift } from './core/drift.mjs';
import {
  auditSopCompliance,
  evaluateCapaReadiness,
  getSiteComplianceOverview,
  draftCapaEscalation,
  recordEsignAttestation,
  verifyLedgerChain,
  exportAuditBundle,
  runRovoAgentTurn,
} from './core/engine.mjs';
import { createSeedState } from './data/fixtures.mjs';

let state = createSeedState();
let ledgerSnapshotBeforeTamper = null;
let selectedFramework = null;
let selectedSopId = 'SOP-MFG-104';
let currentTab = 'overview';
let lastExport = null;
let toastTimer = null;

const MCP_TOOL_TEMPLATES = [
  {
    name: 'get-site-compliance-overview',
    verb: 'GET',
    args: { referenceDate: DEFAULT_REFERENCE_DATE },
  },
  {
    name: 'audit-sop-compliance',
    verb: 'GET',
    args: { sopId: 'SOP-MFG-104', referenceDate: DEFAULT_REFERENCE_DATE },
  },
  {
    name: 'detect-sop-drift',
    verb: 'GET',
    args: { sopId: 'SOP-MFG-104' },
  },
  {
    name: 'evaluate-capa-readiness',
    verb: 'GET',
    args: { capaId: 'CAPA-2026-042', referenceDate: DEFAULT_REFERENCE_DATE },
  },
  {
    name: 'draft-capa-escalation',
    verb: 'CREATE',
    args: {
      sopId: 'SOP-MFG-104',
      title: 'Cold-chain draft drift review',
      initiatorId: 'u-elena-rostova',
      qaReviewerId: 'u-marcus-chen',
      severity: 9,
      occurrence: 5,
      detection: 7,
      dryRun: true,
    },
  },
  {
    name: 'record-esign-attestation',
    verb: 'CREATE',
    args: {
      targetType: 'SOP',
      targetId: 'SOP-STER-201',
      signerId: 'u-marcus-chen',
      signerName: 'Dr. Marcus Chen',
      signerRole: 'VP Quality Assurance',
      meaning: 'Independent QA Review',
      rationale: 'Periodic autoclave sterilization check verified intact.',
      approvalConfirmed: false,
    },
  },
  {
    name: 'export-audit-bundle',
    verb: 'GET',
    args: { format: 'markdown', referenceDate: DEFAULT_REFERENCE_DATE },
  },
];

function esc(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatSimpleMarkdown(text) {
  return esc(text)
    .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>');
}

function getRefDate() {
  const el = document.getElementById('ref-date-input');
  return el && /^\d{4}-\d{2}-\d{2}$/.test(el.value) ? el.value : DEFAULT_REFERENCE_DATE;
}

function showToast(message) {
  const el = document.getElementById('toast-banner');
  if (!el) return;
  el.textContent = message;
  el.classList.remove('hidden');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => el.classList.add('hidden'), 3200);
}

function statusBadgeClass(status) {
  switch (status) {
    case 'COMPLIANT':
    case 'READY':
    case 'NO_DRIFT':
    case 'CURRENT':
    case 'ON_TRACK':
    case 'PASS':
    case 'LOW':
      return 'badge-ok';
    case 'REVIEW_REQUIRED':
    case 'CONDITIONAL':
    case 'MAJOR_DRIFT':
    case 'MINOR_DRIFT':
    case 'DUE_SOON':
    case 'AT_RISK':
    case 'MODERATE':
    case 'HIGH':
      return 'badge-amber';
    default:
      return 'badge-bad';
  }
}

function switchTab(tabName) {
  currentTab = tabName;
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    const active = btn.dataset.tab === tabName;
    btn.classList.toggle('active', active);
    btn.setAttribute('aria-selected', String(active));
  });
  document.querySelectorAll('.tab-panel').forEach((panel) => {
    panel.classList.toggle('active', panel.id === `tab-${tabName}`);
  });
}

function renderHeaderLedgerPill(lv) {
  const pill = document.getElementById('ledger-pill-header');
  if (!pill) return;
  pill.className = `status-pill ${lv.valid ? 'status-ok' : 'status-bad'}`;
  pill.textContent = lv.valid
    ? `Ledger Verified (${lv.entryCount})`
    : `TAMPER ALERT: Seq #${lv.brokenAtSeq}`;
}

function renderFrameworkFilters() {
  const host = document.getElementById('framework-filters');
  if (!host) return;
  const chips = [
    `<button type="button" class="filter-chip ${!selectedFramework ? 'active' : ''}" data-fw="">All Frameworks</button>`,
    ...Object.values(FRAMEWORKS).map(
      (fw) => `<button type="button" class="filter-chip ${selectedFramework === fw.code ? 'active' : ''}" data-fw="${esc(fw.code)}">${esc(fw.shortName)}</button>`
    ),
  ];
  host.innerHTML = chips.join('');
}

function renderKpis(kpis) {
  const host = document.getElementById('kpi-grid');
  if (!host) return;
  const scoreTone = kpis.overallComplianceScore >= 85 ? 'tone-ok' : kpis.overallComplianceScore >= 70 ? 'tone-warn' : 'tone-bad';
  const driftTone = kpis.activeCriticalDrifts === 0 ? 'tone-ok' : 'tone-bad';
  const capaTone = kpis.blockedCapas === 0 ? 'tone-ok' : 'tone-bad';
  const ledgerTone = kpis.ledgerValid ? 'tone-ok' : 'tone-bad';

  host.innerHTML = [
    `<div class="kpi-card ${scoreTone}">
      <div class="kpi-label">SOP Compliance Score</div>
      <div class="kpi-value">${esc(kpis.overallComplianceScore)}/100</div>
      <div class="kpi-sub">${esc(kpis.compliantSops)} compliant &middot; ${esc(kpis.reviewRequiredSops)} review &middot; ${esc(kpis.nonCompliantSops)} non-compliant</div>
    </div>`,
    `<div class="kpi-card ${driftTone}">
      <div class="kpi-label">Critical SOP Drifts</div>
      <div class="kpi-value">${esc(kpis.activeCriticalDrifts)}</div>
      <div class="kpi-sub">${esc(kpis.overdueReviews)} overdue periodic review(s)</div>
    </div>`,
    `<div class="kpi-card tone-blue">
      <div class="kpi-label">Avg. SOP Training</div>
      <div class="kpi-value">${esc(kpis.avgTrainingPct)}%</div>
      <div class="kpi-sub">GxP target threshold &ge; 95.0%</div>
    </div>`,
    `<div class="kpi-card ${capaTone}">
      <div class="kpi-label">Blocked JSM CAPAs</div>
      <div class="kpi-value">${esc(kpis.blockedCapas)} / ${esc(kpis.totalCapas)}</div>
      <div class="kpi-sub">SoD conflicts: ${esc(kpis.sodConflicts)} &middot; Max RPN: ${esc(kpis.maxRpn)}</div>
    </div>`,
    `<div class="kpi-card ${ledgerTone}">
      <div class="kpi-label">Part 11 SHA-256 Ledger</div>
      <div class="kpi-value">${kpis.ledgerValid ? 'INTACT' : 'BROKEN'}</div>
      <div class="kpi-sub">${esc(kpis.ledgerEntries)} chained attestation(s)</div>
    </div>`,
  ].join('');
}

function renderFrameworkChart(matrix) {
  const host = document.getElementById('framework-chart');
  if (!host) return;
  const w = 540;
  const rowH = 38;
  const h = matrix.length * rowH + 24;
  const barX = 148;
  const barW = 300;

  const rows = matrix.map((fw, i) => {
    const y = 16 + i * rowH;
    const fillW = Math.max(4, Math.round((fw.readinessPct / 100) * barW));
    const tone = fw.readinessPct >= 85 ? '#15803d' : fw.readinessPct >= 65 ? '#b45309' : '#b91c1c';
    return `
      <text x="6" y="${y + 16}" font-size="12" font-weight="600" fill="#0f172a">${esc(fw.shortName)}</text>
      <rect x="${barX}" y="${y + 3}" width="${barW}" height="18" rx="5" fill="#e2e8f0"/>
      <rect x="${barX}" y="${y + 3}" width="${fillW}" height="18" rx="5" fill="${tone}"/>
      <text x="${barX + barW + 10}" y="${y + 16}" font-size="12" font-weight="700" fill="#0f172a">${esc(fw.readinessPct)}% (${esc(fw.passedClauses)}/${esc(fw.totalClauses)})</text>
    `;
  }).join('');

  host.innerHTML = `<svg viewBox="0 0 ${w} ${h}" role="img" aria-label="Regulatory framework clause readiness chart">${rows}</svg>`;
}

function renderRpnMatrixChart(capaAudits) {
  const host = document.getElementById('rpn-matrix-chart');
  if (!host) return;
  const w = 520;
  const h = 248;
  const padL = 52;
  const padR = 24;
  const padT = 18;
  const padB = 38;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  const cells = [];
  const rows = 5;
  const cols = 5;
  for (let r = 0; r < rows; r += 1) {
    for (let c = 0; c < cols; c += 1) {
      const sevMid = (rows - r) * 2;
      const occMid = (c + 1) * 2;
      const approx = sevMid * occMid;
      const fill = approx >= 48 ? '#fee2e2' : approx >= 24 ? '#fef3c7' : '#dcfce7';
      cells.push(`<rect x="${padL + (c * plotW) / cols}" y="${padT + (r * plotH) / rows}" width="${plotW / cols}" height="${plotH / rows}" fill="${fill}" stroke="#ffffff" stroke-width="1.5"/>`);
    }
  }

  const bubbles = capaAudits.map((ca) => {
    const cx = padL + ((ca.rpn.occurrence - 0.5) / 10) * plotW;
    const cy = padT + ((10.5 - ca.rpn.severity) / 10) * plotH;
    const radius = 8 + ca.rpn.detection * 1.1;
    const fill = ca.rpn.tier === 'CRITICAL' ? '#b91c1c' : ca.rpn.tier === 'HIGH' ? '#b45309' : ca.rpn.tier === 'MODERATE' ? '#1d4ed8' : '#15803d';
    const shortId = ca.capaId.replace('2026-', '');
    return `
      <g class="graph-node" data-jump-tab="capas" title="${esc(ca.capaId)}: RPN ${esc(ca.rpn.score)}">
        <circle cx="${cx.toFixed(1)}" cy="${cy.toFixed(1)}" r="${radius.toFixed(1)}" fill="${fill}" fill-opacity="0.86" stroke="#ffffff" stroke-width="2"/>
        <text x="${cx.toFixed(1)}" y="${(cy + 3.5).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="700" fill="#ffffff">${esc(ca.rpn.score)}</text>
        <text x="${cx.toFixed(1)}" y="${(cy - radius - 3).toFixed(1)}" text-anchor="middle" font-size="9.5" font-weight="600" fill="#0f172a">${esc(shortId)}</text>
      </g>
    `;
  }).join('');

  host.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" role="img" aria-label="ISO 14971 CAPA Risk Priority Number matrix">
      ${cells.join('')}
      <text x="${padL + plotW / 2}" y="${h - 10}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#475569">Occurrence Rating (1 &rarr; 10)</text>
      <text x="16" y="${padT + plotH / 2}" text-anchor="middle" font-size="11.5" font-weight="600" fill="#475569" transform="rotate(-90 16 ${padT + plotH / 2})">Severity (1 &rarr; 10)</text>
      ${bubbles}
    </svg>
  `;
}

function renderTraceabilityGraph(graph) {
  const host = document.getElementById('traceability-graph');
  const countEl = document.getElementById('graph-counts');
  if (!host) return;
  if (countEl) {
    countEl.textContent = `${graph.nodes.length} entities · ${graph.edges.length} links`;
  }

  const capas = graph.nodes.filter((n) => n.kind === 'CAPA');
  const sops = graph.nodes.filter((n) => n.kind === 'SOP');
  const atts = graph.nodes.filter((n) => n.kind === 'ATTESTATION');

  const maxRows = Math.max(capas.length, sops.length, atts.length, 1);
  const w = 1040;
  const rowGap = 54;
  const h = Math.max(240, maxRows * rowGap + 62);

  const pos = new Map();
  const boxW = 228;
  const boxH = 38;

  const placeCol = (list, x) => {
    const startY = 44 + ((maxRows - list.length) * rowGap) / 2;
    list.forEach((n, idx) => {
      pos.set(n.id, { x, y: startY + idx * rowGap, node: n });
    });
  };

  placeCol(capas, 26);
  placeCol(sops, 404);
  placeCol(atts, 782);

  const edgesSvg = graph.edges.map((e) => {
    const a = pos.get(e.from);
    const b = pos.get(e.to);
    if (!a || !b) return '';
    const isLeftToMid = a.x < b.x;
    const x1 = isLeftToMid ? a.x + boxW : a.x;
    const y1 = a.y + boxH / 2;
    const x2 = isLeftToMid ? b.x : b.x + boxW;
    const y2 = b.y + boxH / 2;
    const cx = (x1 + x2) / 2;
    const stroke = e.relation === 'IMPACTS_SOP' ? '#1d4ed8' : '#0f766e';
    const dash = e.relation === 'IMPACTS_SOP' ? '' : 'stroke-dasharray="5 3"';
    return `<path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="${stroke}" stroke-opacity="0.65" stroke-width="2" ${dash}/>`;
  }).join('');

  const nodeColor = (n) => {
    if (n.status === 'NON_COMPLIANT' || n.status === 'BLOCKED' || n.status === 'TAMPERED') return '#b91c1c';
    if (n.status === 'REVIEW_REQUIRED' || n.status === 'CONDITIONAL') return '#b45309';
    return '#15803d';
  };

  const nodesSvg = [...pos.values()].map(({ x, y, node }) => {
    const stroke = nodeColor(node);
    const shortSub = node.sublabel.length > 31 ? `${node.sublabel.slice(0, 30)}…` : node.sublabel;
    const jumpTab = node.kind === 'SOP' ? 'sops' : node.kind === 'CAPA' ? 'capas' : 'ledger';
    const jumpSop = node.kind === 'SOP' ? `data-jump-sop="${esc(node.id)}"` : '';
    return `
      <g class="graph-node" data-jump-tab="${jumpTab}" ${jumpSop}>
        <rect x="${x}" y="${y}" width="${boxW}" height="${boxH}" rx="7" fill="#ffffff" stroke="${stroke}" stroke-width="2"/>
        <rect x="${x}" y="${y}" width="6" height="${boxH}" rx="2" fill="${stroke}"/>
        <text x="${x + 14}" y="${y + 15}" font-size="11.5" font-weight="700" fill="#0f172a">${esc(node.label)} <tspan font-size="10" fill="${stroke}">[${esc(node.status)}]</tspan></text>
        <text x="${x + 14}" y="${y + 29}" font-size="10" fill="#475569">${esc(shortSub)}</text>
      </g>
    `;
  }).join('');

  host.innerHTML = `
    <svg viewBox="0 0 ${w} ${h}" style="min-width:740px" role="img" aria-label="Cross-product entity traceability graph">
      <text x="140" y="24" text-anchor="middle" font-size="11.5" font-weight="700" fill="#1e40af">JIRA SERVICE MANAGEMENT (CAPA / DEV)</text>
      <text x="518" y="24" text-anchor="middle" font-size="11.5" font-weight="700" fill="#0f172a">CONFLUENCE (CONTROLLED SOPs)</text>
      <text x="896" y="24" text-anchor="middle" font-size="11.5" font-weight="700" fill="#115e59">FORGE KVS (SHA-256 ATTESTATIONS)</text>
      ${edgesSvg}
      ${nodesSvg}
    </svg>
  `;
}

function renderSopTable(sopAudits) {
  const tbody = document.getElementById('sop-table-body');
  if (!tbody) return;
  tbody.innerHTML = sopAudits.map((sa) => `
    <tr class="${sa.sopId === selectedSopId ? 'selected' : ''}" data-select-sop="${esc(sa.sopId)}">
      <td><strong><code>${esc(sa.sopId)}</code></strong></td>
      <td>${esc(sa.title)}<div class="muted-sm">${esc(sa.department)} &middot; ${esc(sa.site)}</div></td>
      <td><div class="fw-tags">${sa.frameworks.map((fw) => `<span class="badge badge-slate">${esc(FRAMEWORKS[fw]?.shortName || fw)}</span>`).join('')}</div></td>
      <td><code>v${esc(sa.effectiveVersion)}</code> &rarr; <code>v${esc(sa.draftVersion)}</code></td>
      <td>${esc(sa.trainingPct)}% <span class="muted-sm">(${esc(sa.trainingCompleted)}/${esc(sa.trainingTotal)})</span></td>
      <td>${esc(sa.nextReviewDate)}<br><span class="badge ${statusBadgeClass(sa.reviewStatus)}">${esc(sa.reviewStatus)}</span></td>
      <td><span class="badge ${statusBadgeClass(sa.driftSummary.verdict)}">${esc(sa.driftSummary.verdict)}</span></td>
      <td><strong>${esc(sa.score)}</strong>/100</td>
      <td><span class="badge ${statusBadgeClass(sa.status)}">${esc(sa.status)}</span></td>
    </tr>
  `).join('');
}

function renderSopDetail() {
  const host = document.getElementById('sop-detail-panel');
  if (!host) return;
  const sop = state.sops.find((s) => s.id === selectedSopId) || state.sops[0];
  if (!sop) return;
  selectedSopId = sop.id;

  const audit = auditSopCompliance(sop, state, getRefDate());
  const drift = detectSopDrift(sop.baselineText, sop.draftText, {
    sopId: sop.id,
    baselineVersion: sop.effectiveVersion,
    draftVersion: sop.draftVersion,
  });

  const findingsHtml = drift.findings.length > 0
    ? drift.findings.map((f) => `
      <div class="finding-item sev-${esc(f.severity)}">
        <div class="finding-top">
          <span><span class="badge ${f.severity === 'CRITICAL' ? 'badge-bad' : f.severity === 'HIGH' ? 'badge-amber' : f.severity === 'MEDIUM' ? 'badge-blue' : 'badge-teal'}">${esc(f.severity)}</span> <strong>${esc(f.category)}</strong></span>
          <code>${esc(f.citation)}</code>
        </div>
        <div>${esc(f.summary)}</div>
        ${(f.before || f.after) ? `
          <div class="diff-snippet">
            ${f.before ? `<div class="diff-before">- ${esc(f.before)}</div>` : ''}
            ${f.after ? `<div class="diff-after">+ ${esc(f.after)}</div>` : ''}
          </div>
        ` : ''}
      </div>
    `).join('')
    : `<div class="alert-banner ok">Zero regulatory drift detected &mdash; candidate draft matches effective baseline SHA-256 bit-for-bit.</div>`;

  const clausesHtml = audit.clauseResults.map((c) => `
    <li class="${c.status === 'FAIL' ? 'fail' : ''}">
      <span class="check-icon">${c.status === 'PASS' ? '&#10003;' : '&#10007;'}</span>
      <div><strong>${esc(c.citation)}</strong> &mdash; ${esc(c.title)}<div class="muted-sm">${esc(c.detail)}</div></div>
    </li>
  `).join('');

  host.innerHTML = `
    <article class="card">
      <div class="card-head">
        <div>
          <h3>Confluence Byline Inspector: ${esc(sop.id)} &mdash; ${esc(sop.title)}</h3>
          <p class="muted-sm">
            Page ID: <code>${esc(sop.confluencePageId)}</code> &middot;
            Author: ${esc(sop.authorName)} (<code>${esc(sop.authorId)}</code>) &middot;
            QA Owner: ${esc(sop.qaOwnerName)} (<code>${esc(sop.qaOwnerId)}</code>) &middot;
            Change Control Required: <strong>${drift.requiresChangeControl ? 'YES' : 'NO'}</strong>
          </p>
        </div>
        <div class="action-row">
          <span class="badge ${statusBadgeClass(audit.status)}">Score ${esc(audit.score)}/100 &middot; ${esc(audit.status)}</span>
          <span class="badge ${statusBadgeClass(drift.verdict)}">${esc(drift.verdict)} (Risk ${esc(drift.riskScore)}/100)</span>
        </div>
      </div>

      <div class="action-row" style="margin-bottom:10px;">
        <button type="button" id="btn-sop-restore" class="btn-secondary btn-xs">Sync Draft = Effective Baseline</button>
        <button type="button" id="btn-sop-inject" class="btn-outline-danger btn-xs">Inject Weakening Edit (SHALL &rarr; MAY)</button>
      </div>

      <div class="diff-editor-grid">
        <div class="field">
          <label>Effective Baseline (v${esc(sop.effectiveVersion)}) &middot; SHA-256 <code>${esc(drift.baselineHash.slice(0, 14))}&hellip;</code></label>
          <textarea id="sop-baseline-text" rows="10" class="mono-textarea" readonly>${esc(sop.baselineText)}</textarea>
        </div>
        <div class="field">
          <label for="sop-draft-text">Working Confluence Draft (v${esc(sop.draftVersion)}) &mdash; <strong>Edit Live!</strong> &middot; SHA-256 <code>${esc(drift.draftHash.slice(0, 14))}&hellip;</code></label>
          <textarea id="sop-draft-text" rows="10" class="mono-textarea">${esc(sop.draftText)}</textarea>
        </div>
      </div>

      <h4 style="margin:16px 0 8px;">Deterministic Drift Findings (${esc(drift.findings.length)})</h4>
      <div class="finding-list">${findingsHtml}</div>

      <h4 style="margin:16px 0 8px;">Clause-by-Clause Audit Checklist (${esc(audit.clauseResults.filter((x) => x.status === 'PASS').length)}/${esc(audit.clauseResults.length)} Passed)</h4>
      <ul class="check-list">${clausesHtml}</ul>
    </article>
  `;

  const draftArea = document.getElementById('sop-draft-text');
  if (draftArea) {
    draftArea.addEventListener('input', (e) => {
      sop.draftText = e.target.value;
      const ov = getSiteComplianceOverview(state, { referenceDate: getRefDate(), framework: selectedFramework });
      renderKpis(ov.kpis);
      renderFrameworkChart(ov.frameworkMatrix);
      renderTraceabilityGraph(ov.traceabilityGraph);
      renderSopTable(getSiteComplianceOverview(state, { referenceDate: getRefDate() }).sopAudits);
      const curPos = e.target.selectionStart;
      renderSopDetail();
      const refreshed = document.getElementById('sop-draft-text');
      if (refreshed) {
        refreshed.focus();
        refreshed.setSelectionRange(curPos, curPos);
      }
    });
  }

  document.getElementById('btn-sop-restore')?.addEventListener('click', () => {
    sop.draftText = sop.baselineText;
    sop.draftVersion = sop.effectiveVersion;
    showToast(`Restored ${sop.id} draft to effective baseline v${sop.effectiveVersion}.`);
    renderAll();
  });

  document.getElementById('btn-sop-inject')?.addEventListener('click', () => {
    sop.draftText = sop.draftText.replace(/\bSHALL\b/, 'MAY').replace(/\bMUST\b/, 'SHOULD');
    if (!sop.draftVersion.includes('draft')) sop.draftVersion = `${sop.effectiveVersion}-draft`;
    showToast(`Injected normative-verb weakening into ${sop.id} working draft.`);
    renderAll();
  });
}

function renderCapas(capaAudits) {
  const host = document.getElementById('capa-grid');
  if (!host) return;
  host.innerHTML = capaAudits.map((ca) => `
    <article class="capa-card verdict-${esc(ca.verdict)}">
      <div class="card-head" style="margin-bottom:0;">
        <div>
          <span class="badge badge-slate">${esc(ca.recordKind)}</span>
          <strong style="margin-left:4px;">${esc(ca.capaId)}</strong>
          <code>${esc(ca.jsmKey)}</code>
        </div>
        <span class="badge ${statusBadgeClass(ca.verdict)}">${esc(ca.verdict)} (${esc(ca.readinessScore)}%)</span>
      </div>
      <div style="font-weight:600;font-size:14px;">${esc(ca.title)}</div>
      <div class="chip-row">
        <span class="badge ${statusBadgeClass(ca.rpn.tier)}">RPN ${esc(ca.rpn.score)} (${esc(ca.rpn.severity)}&times;${esc(ca.rpn.occurrence)}&times;${esc(ca.rpn.detection)} &middot; ${esc(ca.rpn.tier)})</span>
        <span class="badge ${statusBadgeClass(ca.slaStatus)}">SLA: ${esc(ca.slaStatus)} (due ${esc(ca.dueDate)})</span>
        <span class="badge ${ca.sodValid ? 'badge-ok' : 'badge-bad'}">${ca.sodValid ? 'SoD PASS' : 'SoD CONFLICT'}</span>
      </div>
      <div class="muted-sm">
        Author: ${esc(ca.authorName)} (<code>${esc(ca.authorId)}</code>) &middot;
        QA Approver: ${esc(ca.qaApproverName)} (<code>${esc(ca.qaApproverId)}</code>)
      </div>
      <ul class="check-list">
        ${ca.checks.map((ch) => `
          <li class="${ch.passed ? '' : 'fail'}">
            <span class="check-icon">${ch.passed ? '&#10003;' : '&#10007;'}</span>
            <div><strong>${esc(ch.label)}:</strong> ${esc(ch.detail)}</div>
          </li>
        `).join('')}
      </ul>
      ${!ca.sodValid ? `
        <div class="action-row">
          <button type="button" class="btn-primary btn-xs" data-fix-sod="${esc(ca.capaId)}">
            Reassign Independent QA Approver (Dr. Marcus Chen)
          </button>
        </div>
      ` : ''}
    </article>
  `).join('');
}

function renderLedger(lv) {
  const banner = document.getElementById('ledger-status-banner');
  const list = document.getElementById('ledger-chain-list');
  if (banner) {
    banner.className = `alert-banner ${lv.valid ? 'ok' : 'bad'}`;
    banner.innerHTML = lv.valid
      ? `<strong>CRYPTOGRAPHIC INTEGRITY VERIFIED:</strong> ${esc(lv.reason)}<br>Head SHA-256: <code>${esc(lv.headHash)}</code>`
      : `<strong>TAMPER ALERT &mdash; CHAIN COMPROMISED AT SEQ #${esc(lv.brokenAtSeq)}:</strong> ${esc(lv.reason)}<br>Expected: <code>${esc(lv.expectedHash)}</code><br>Observed: <code>${esc(lv.observedHash)}</code>`;
  }
  if (list) {
    list.innerHTML = state.ledger.map((e) => {
      const broken = !lv.valid && lv.brokenAtSeq !== null && e.seq >= lv.brokenAtSeq;
      return `
        <div class="chain-block ${broken ? 'tampered' : ''}">
          <div class="card-head" style="margin-bottom:4px;">
            <div>
              <span class="badge ${broken ? 'badge-bad' : 'badge-ok'}">SEQ #${esc(e.seq)} ${broken ? 'INVALID' : 'VERIFIED'}</span>
              <strong style="margin-left:6px;">${esc(e.targetType)} ${esc(e.targetId)}</strong>
              <span class="muted-sm">(${esc(e.targetVersion)})</span>
            </div>
            <code>${esc(e.timestampUtc)}</code>
          </div>
          <div><strong>${esc(e.meaning)}</strong> &mdash; ${esc(e.signerName)} (${esc(e.signerRole)}, <code>${esc(e.signerId)}</code>)</div>
          <div class="muted-sm" style="margin-top:3px;">Rationale: ${esc(e.rationale)}</div>
          <div class="hash-row">
            <div class="hash-cell"><strong>prevHash:</strong> ${esc(e.prevHash.slice(0, 24))}&hellip;</div>
            <div class="hash-cell"><strong>documentHash:</strong> ${esc(e.documentHash.slice(0, 24))}&hellip;</div>
            <div class="hash-cell"><strong>entryHash:</strong> ${esc(e.entryHash.slice(0, 24))}&hellip;</div>
          </div>
        </div>
      `;
    }).join('');
  }
}

function populateSelects() {
  const escSop = document.getElementById('esc-sop');
  if (escSop) {
    const prev = escSop.value;
    escSop.innerHTML = state.sops.map((s) => `<option value="${esc(s.id)}">${esc(s.id)} &mdash; ${esc(s.title)}</option>`).join('');
    if (prev && state.sops.some((s) => s.id === prev)) escSop.value = prev;
  }

  const attTarget = document.getElementById('att-target');
  if (attTarget) {
    const prev = attTarget.value;
    const opts = [
      ...state.sops.map((s) => `<option value="SOP:${esc(s.id)}">SOP &middot; ${esc(s.id)} (author: ${esc(s.authorId)})</option>`),
      ...state.capas.map((c) => `<option value="CAPA:${esc(c.id)}">CAPA &middot; ${esc(c.id)} (author: ${esc(c.authorId)})</option>`),
    ];
    attTarget.innerHTML = opts.join('');
    if (prev) attTarget.value = prev;
  }
}

function appendAgentMessage(role, payload) {
  const feed = document.getElementById('chat-feed');
  if (!feed) return;
  const div = document.createElement('div');
  if (role === 'user') {
    div.className = 'msg msg-user';
    div.textContent = payload;
  } else {
    div.className = 'msg msg-agent';
    const traceHtml = (payload.trace || []).map((t) => `
      <details class="trace-details">
        <summary>Tool call: <code>${esc(t.tool)}</code> [${esc(t.actionVerb)}]</summary>
        <pre class="code-box">${esc(JSON.stringify({ args: t.args, result: t.result }, null, 2))}</pre>
      </details>
    `).join('');
    div.innerHTML = `
      <div>
        <span class="badge badge-teal">ReguLens GxP Auditor</span>
        <span class="badge badge-slate">skill: ${esc(payload.skillUsed)}</span>
      </div>
      <div class="msg-body">${formatSimpleMarkdown(payload.answer)}</div>
      ${traceHtml}
    `;
  }
  feed.appendChild(div);
  feed.scrollTop = feed.scrollHeight;
}

function invokeLocalMcpTool(name, args) {
  const ref = args?.referenceDate || getRefDate();
  switch (name) {
    case 'get-site-compliance-overview':
      return getSiteComplianceOverview(state, { framework: args?.framework, referenceDate: ref });
    case 'audit-sop-compliance': {
      const sop = state.sops.find((s) => s.id === args?.sopId || s.confluencePageId === String(args?.sopId || ''));
      return auditSopCompliance(sop, state, ref);
    }
    case 'detect-sop-drift': {
      if (typeof args?.baselineText === 'string' && typeof args?.draftText === 'string') {
        return { ok: true, ...detectSopDrift(args.baselineText, args.draftText, { sopId: args.sopId || 'INLINE' }) };
      }
      const sop = state.sops.find((s) => s.id === args?.sopId);
      if (!sop) return { ok: false, error: 'SOP_NOT_FOUND', message: 'Provide valid sopId or inline baselineText + draftText.' };
      return { ok: true, ...detectSopDrift(sop.baselineText, sop.draftText, { sopId: sop.id, baselineVersion: sop.effectiveVersion, draftVersion: sop.draftVersion }) };
    }
    case 'evaluate-capa-readiness': {
      const capa = state.capas.find((c) => c.id === args?.capaId || c.jsmKey === args?.capaId);
      return evaluateCapaReadiness(capa, state, ref);
    }
    case 'draft-capa-escalation': {
      const res = draftCapaEscalation(args, state, ref);
      if (res.ok && res.persisted) renderAll();
      return res;
    }
    case 'record-esign-attestation': {
      const res = recordEsignAttestation(args, state, args?.timestampUtc || `${ref}T15:00:00Z`);
      if (res.ok) renderAll();
      return res;
    }
    case 'export-audit-bundle':
      return exportAuditBundle(state, args?.format || 'markdown', ref);
    default:
      return { ok: false, error: 'UNKNOWN_TOOL', message: `Unknown tool "${name}".` };
  }
}

function renderExport(format) {
  lastExport = exportAuditBundle(state, format, getRefDate());
  const meta = document.getElementById('export-meta');
  const pre = document.getElementById('export-preview');
  if (meta) {
    meta.innerHTML = `File: <code>${esc(lastExport.filename)}</code> &middot; SHA-256: <code>${esc(lastExport.sha256.slice(0, 20))}&hellip;</code> &middot; ${esc(lastExport.content.length)} bytes &middot; Ledger: <strong>${lastExport.ledgerValid ? 'VERIFIED' : 'ALERT'}</strong>`;
  }
  if (pre) {
    pre.textContent = lastExport.content;
  }
}

function renderAll() {
  const refDate = getRefDate();
  const filteredOverview = getSiteComplianceOverview(state, { referenceDate: refDate, framework: selectedFramework });
  const fullOverview = selectedFramework
    ? getSiteComplianceOverview(state, { referenceDate: refDate })
    : filteredOverview;

  renderHeaderLedgerPill(fullOverview.ledgerVerification);
  renderFrameworkFilters();
  renderKpis(filteredOverview.kpis);
  renderFrameworkChart(filteredOverview.frameworkMatrix);
  renderRpnMatrixChart(filteredOverview.capaAudits);
  renderTraceabilityGraph(filteredOverview.traceabilityGraph);
  renderSopTable(fullOverview.sopAudits);
  renderSopDetail();
  renderCapas(fullOverview.capaAudits);
  renderLedger(fullOverview.ledgerVerification);
  populateSelects();
  renderExport(lastExport ? lastExport.format : 'markdown');
}

function initMcpPanel() {
  const sel = document.getElementById('mcp-tool-select');
  const argsBox = document.getElementById('mcp-args-input');
  const respBox = document.getElementById('mcp-response');
  if (!sel || !argsBox || !respBox) return;

  sel.innerHTML = MCP_TOOL_TEMPLATES.map(
    (t) => `<option value="${esc(t.name)}">[${esc(t.verb)}] ${esc(t.name)}</option>`
  ).join('');

  const loadTemplate = () => {
    const tpl = MCP_TOOL_TEMPLATES.find((t) => t.name === sel.value) || MCP_TOOL_TEMPLATES[0];
    argsBox.value = JSON.stringify(tpl.args, null, 2);
  };
  sel.addEventListener('change', loadTemplate);
  loadTemplate();

  const runSelected = () => {
    try {
      const parsedArgs = JSON.parse(argsBox.value || '{}');
      const output = invokeLocalMcpTool(sel.value, parsedArgs);
      const envelope = {
        jsonrpc: '2.0',
        id: 1,
        result: {
          isError: output?.ok === false,
          structuredContent: output,
        },
      };
      respBox.textContent = JSON.stringify(envelope, null, 2);
    } catch (err) {
      respBox.textContent = JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        error: { code: -32700, message: `Invalid JSON arguments: ${err.message}` },
      }, null, 2);
    }
  };

  document.getElementById('btn-mcp-run')?.addEventListener('click', runSelected);
  document.getElementById('btn-mcp-list')?.addEventListener('click', () => {
    respBox.textContent = JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: {
        protocolVersion: '2025-03-26',
        serverInfo: { name: 'regulens-compliance-mcp', version: '1.0.0' },
        tools: MCP_TOOL_TEMPLATES.map((t) => ({ name: t.name, actionVerb: t.verb, sampleArguments: t.args })),
      },
    }, null, 2);
  });

  runSelected();
}

function wireEvents() {
  document.querySelectorAll('.tab-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchTab(btn.dataset.tab));
  });

  document.getElementById('ref-date-input')?.addEventListener('change', renderAll);

  document.getElementById('btn-reset-top')?.addEventListener('click', () => {
    state = createSeedState();
    ledgerSnapshotBeforeTamper = null;
    selectedFramework = null;
    selectedSopId = 'SOP-MFG-104';
    document.getElementById('ref-date-input').value = DEFAULT_REFERENCE_DATE;
    renderAll();
    showToast('Demo workspace reset to initial verified seed state.');
  });

  document.getElementById('framework-filters')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-fw]');
    if (!btn) return;
    selectedFramework = btn.dataset.fw || null;
    renderAll();
  });

  document.body.addEventListener('click', (e) => {
    const row = e.target.closest('[data-select-sop]');
    if (row) {
      selectedSopId = row.dataset.selectSop;
      renderSopTable(getSiteComplianceOverview(state, { referenceDate: getRefDate() }).sopAudits);
      renderSopDetail();
      return;
    }

    const jump = e.target.closest('[data-jump-tab]');
    if (jump) {
      if (jump.dataset.jumpSop) selectedSopId = jump.dataset.jumpSop;
      switchTab(jump.dataset.jumpTab);
      renderAll();
      return;
    }

    const fixBtn = e.target.closest('[data-fix-sod]');
    if (fixBtn) {
      const capa = state.capas.find((c) => c.id === fixBtn.dataset.fixSod);
      if (capa) {
        capa.qaApproverId = 'u-marcus-chen';
        capa.qaApproverName = 'Dr. Marcus Chen';
        renderAll();
        showToast(`Resolved 21 CFR §11.10(g) SoD conflict on ${capa.id}.`);
      }
      return;
    }

    const expBtn = e.target.closest('[data-export]');
    if (expBtn) {
      renderExport(expBtn.dataset.export);
      showToast(`Generated ${expBtn.dataset.export.toUpperCase()} inspection packet.`);
    }
  });

  // Escalation form
  const readEscInput = (dryRun) => ({
    sopId: document.getElementById('esc-sop').value,
    title: document.getElementById('esc-title').value,
    initiatorId: document.getElementById('esc-initiator').value,
    qaReviewerId: document.getElementById('esc-reviewer').value,
    rcaMethod: document.getElementById('esc-rca').value,
    severity: Number(document.getElementById('esc-sev').value),
    occurrence: Number(document.getElementById('esc-occ').value),
    detection: Number(document.getElementById('esc-det').value),
    dryRun,
    approvalConfirmed: document.getElementById('esc-confirm').checked,
  });

  const showEscOut = (res) => {
    const out = document.getElementById('escalation-output');
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(res, null, 2);
  };

  document.getElementById('btn-esc-preview')?.addEventListener('click', () => {
    const res = draftCapaEscalation(readEscInput(true), state, getRefDate());
    showEscOut(res);
    showToast(res.ok ? 'Dry-run CAPA preview generated (no state mutated).' : `Blocked: ${res.error}`);
  });

  document.getElementById('btn-esc-sod-test')?.addEventListener('click', () => {
    const initId = document.getElementById('esc-initiator').value || 'u-elena-rostova';
    document.getElementById('esc-reviewer').value = initId;
    const res = draftCapaEscalation(readEscInput(true), state, getRefDate());
    showEscOut(res);
    showToast('21 CFR §11.10(g) blocked initiator self-review.');
  });

  document.getElementById('escalation-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const res = draftCapaEscalation(readEscInput(false), state, getRefDate());
    showEscOut(res);
    if (res.ok && res.persisted) {
      renderAll();
      showToast(`Committed ${res.capa.id} to workspace KVS.`);
    } else {
      showToast(`Write blocked: ${res.error}`);
    }
  });

  // Ledger tamper simulation
  document.getElementById('btn-tamper-sim')?.addEventListener('click', () => {
    if (state.ledger.length < 2) return;
    if (!ledgerSnapshotBeforeTamper) {
      ledgerSnapshotBeforeTamper = structuredClone(state.ledger);
    }
    state.ledger[1].rationale = `${state.ledger[1].rationale} [BACKDATED]`;
    renderAll();
    showToast('Simulated 1-byte tamper on Seq #2 — SHA-256 chain alert triggered!');
  });

  document.getElementById('btn-ledger-restore')?.addEventListener('click', () => {
    if (ledgerSnapshotBeforeTamper) {
      state.ledger = structuredClone(ledgerSnapshotBeforeTamper);
      ledgerSnapshotBeforeTamper = null;
      renderAll();
      showToast('Restored verified SHA-256 attestation chain.');
    } else {
      const check = verifyLedgerChain(state.ledger);
      showToast(check.valid ? 'Ledger is already intact.' : 'Reset demo workspace to restore seed chain.');
    }
  });

  // Attestation preset & submit
  const applySignerPreset = () => {
    const preset = document.getElementById('att-preset').value;
    const [tType, tId] = document.getElementById('att-target').value.split(':');
    const target = tType === 'SOP'
      ? state.sops.find((s) => s.id === tId)
      : state.capas.find((c) => c.id === tId);
    if (preset === 'self-trap' && target) {
      document.getElementById('att-signer-id').value = target.authorId;
      document.getElementById('att-signer-name').value = target.authorName;
      document.getElementById('att-signer-role').value = 'Document Author';
      document.getElementById('att-meaning').value = 'Independent QA Review';
    } else if (preset === 'elena') {
      document.getElementById('att-signer-id').value = 'u-elena-rostova';
      document.getElementById('att-signer-name').value = 'Elena Rostova';
      document.getElementById('att-signer-role').value = 'QA Director';
    } else {
      document.getElementById('att-signer-id').value = 'u-marcus-chen';
      document.getElementById('att-signer-name').value = 'Dr. Marcus Chen';
      document.getElementById('att-signer-role').value = 'VP Quality Assurance';
    }
  };
  document.getElementById('att-preset')?.addEventListener('change', applySignerPreset);
  document.getElementById('att-target')?.addEventListener('change', () => {
    if (document.getElementById('att-preset').value === 'self-trap') applySignerPreset();
  });

  document.getElementById('attest-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const [targetType, targetId] = document.getElementById('att-target').value.split(':');
    const res = recordEsignAttestation({
      targetType,
      targetId,
      signerId: document.getElementById('att-signer-id').value,
      signerName: document.getElementById('att-signer-name').value,
      signerRole: document.getElementById('att-signer-role').value,
      meaning: document.getElementById('att-meaning').value,
      rationale: document.getElementById('att-rationale').value,
      approvalConfirmed: document.getElementById('att-confirm').checked,
    }, state, new Date().toISOString().replace(/\.\d{3}Z$/, 'Z'));
    const out = document.getElementById('attest-output');
    out.classList.remove('hidden');
    out.textContent = JSON.stringify(res, null, 2);
    if (res.ok) {
      ledgerSnapshotBeforeTamper = null;
      renderAll();
      showToast(`Sealed attestation Seq #${res.entry.seq} to SHA-256 ledger.`);
    } else {
      showToast(`Attestation rejected: ${res.error}`);
    }
  });

  // Rovo Agent chat
  const runPrompt = (text) => {
    const q = String(text || '').trim();
    if (!q) return;
    appendAgentMessage('user', q);
    const turn = runRovoAgentTurn(q, state, getRefDate());
    appendAgentMessage('agent', turn);
  };

  document.getElementById('rovo-starters')?.addEventListener('click', (e) => {
    const chip = e.target.closest('[data-prompt]');
    if (!chip) return;
    runPrompt(chip.dataset.prompt);
  });

  document.getElementById('chat-form')?.addEventListener('submit', (e) => {
    e.preventDefault();
    const input = document.getElementById('chat-input');
    runPrompt(input.value);
    input.value = '';
  });

  // Download export
  document.getElementById('btn-download-export')?.addEventListener('click', () => {
    if (!lastExport) renderExport('markdown');
    const blob = new Blob([lastExport.content], { type: lastExport.mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = lastExport.filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${lastExport.filename}`);
  });
}

// Boot
wireEvents();
renderAll();
initMcpPanel();
appendAgentMessage('agent', runRovoAgentTurn('Summarize our site GxP compliance posture and open critical CAPAs.', state, DEFAULT_REFERENCE_DATE));
