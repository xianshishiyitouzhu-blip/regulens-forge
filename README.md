# ReguLens Forge

**Atlassian Forge, Rovo Agent, and MCP compliance copilot for regulated life sciences, MedTech, and GxP manufacturing teams** — connecting **Confluence** controlled SOPs, **Jira Service Management (JSM)** CAPA/deviation queues, **Rovo Agents & Skills**, **Rovo MCP**, and a tamper-evident **SHA-256 Forge KVS evidence ledger**.

> Built for **Atlassian Codegeist 2026** — *Apps for Specialized Industries* (with bonus eligibility for *Best Agents* and *Best App with Atlassian MCP*).

- **Live Interactive Sandbox (No Install Required):** https://xianshishiyitouzhu-blip.github.io/regulens-forge/
- **Repository:** https://github.com/xianshishiyitouzhu-blip/regulens-forge
- **License:** MIT

---

## Why Regulated Teams Need ReguLens Forge

Biotech, medical-device, pharmaceutical, and healthcare QA/RA teams manage Standard Operating Procedures (SOPs) in **Confluence** while running Deviations, CAPAs, and Change Controls in **Jira Service Management**. Ahead of an FDA or ISO 13485 notified-body audit — especially under the **FDA Quality Management System Regulation (21 CFR Part 820 QMSR, effective February 2, 2026, incorporating ISO 13485:2016)** — a single quiet draft edit can trigger a critical finding:

- Weakening a mandatory verb (`SHALL` / `MUST` → `SHOULD` / `MAY`) or flipping a prohibition (`SHALL NOT` → `MAY`)
- Broadening an acceptance range (`2–8 °C` → `2–15 °C`) or relaxing a monitoring interval (`<= 15 min` → `<= 60 min`)
- Removing a statutory citation (`Annex 11 §12`) or deleting a controlled section heading without change control
- Closing a JSM CAPA where the **author self-approves** in violation of **21 CFR §11.10(g)** separation of duties

**ReguLens Forge** solves this with **100% deterministic, zero-hallucination rules** inside Atlassian Forge, exposed to humans (Confluence + JSM UI), **Rovo Agents** (`rovo:agent` + 3 reusable `rovo:skill` playbooks), and external AI clients (**`rovo:mcp`** + standalone JSON-RPC 2.0 MCP server).

---

## Core Capabilities

| Capability | Forge Module / Entrypoint | What It Enforces |
| :--- | :--- | :--- |
| **Site GxP Command Center** | `confluence:globalPage` (`regulens-command-center`) | Cross-framework readiness (`21 CFR Part 11`, `21 CFR 820 QMSR`, `ISO 13485:2016`, `EU MDR 2017/745`, `HIPAA 45 CFR §164.312`, `EU GMP Annex 11`), ISO 14971 RPN heatmap, and interactive SVG cross-product traceability graph. |
| **Live SOP Audit & Drift Lab** | `confluence:contentBylineItem` + `avi:confluence:updated:page` trigger | Clause-by-clause audit scoring, training acknowledgment threshold (`>= 95%`), periodic review countdowns, and LCS-based **normative-verb, prohibition-flip, numerical-tolerance, citation-removal & heading-deletion detection**. |
| **JSM CAPA Readiness Gate** | `jiraServiceManagement:queuePage` + `avi:jira:updated:issue` trigger | **ISO 14971 / ICH Q9 `RPN = S × O × D`** risk tiering, root-cause methodology checks (`5-Why`, `Ishikawa`, `FMEA`, `Fault Tree`), containment & effectiveness gating, SLA countdowns, and **21 CFR §11.10(g) Separation-of-Duties blocking**. |
| **Approval-Gated Write Flows** | `action` (`draft-capa-escalation`) | Defaults to `dryRun: true` preview; requires explicit `approvalConfirmed: true` and an independent `qaReviewerId !== initiatorId` before mutating Forge KVS. |
| **Part 11 SHA-256 Evidence Ledger** | Forge KVS (`storage:app`) + `record-esign-attestation` | Pure-JS **FIPS 180-4 SHA-256** hash-chained electronic attestation log (`21 CFR §11.50` name, role, UTC timestamp, meaning, rationale, `documentHash`, `prevHash`, `entryHash`) verified bit-for-bit against Node `node:crypto` — with an interactive **1-byte tamper simulator**. |
| **Rovo Agent & Reusable Skills** | `rovo:agent` + 3× `rovo:skill` (`skills/*/SKILL.md`) | `sop-drift-auditor`, `capa-root-cause-reviewer`, and `part11-evidence-bundler` following the open Agent Skills YAML frontmatter spec. |
| **Model Context Protocol (MCP)** | `rovo:mcp` (`ReguLens Compliance MCP`) + `src/mcp-server.mjs` | Exposes all 7 Forge actions (`tools/list`, `tools/call`), 3 `SKILL.md` resources (`resources/read`), and 2 inspection prompts (`prompts/get`) over Atlassian Cloud MCP or local zero-dep stdio/HTTP JSON-RPC 2.0 (`2025-03-26`). |
| **Inspector Packet Export** | `action` (`export-audit-bundle`) | Generates deterministic **Markdown**, **JSON**, and **RFC-4180 formula-safe CSV** (neutralizing `=`, `+`, `-`, `@`, `\t`, `\r` spreadsheet formula injection) with live SHA-256 ledger integrity proof. |

---

## Architecture

```text
regulens-forge/
├── manifest.yml                         # Schema-validated Atlassian Forge manifest (nodejs22.x)
├── package.json                         # Zero runtime npm dependencies for local/CI/sandbox
├── server.mjs                           # Hardened loopback static server for local sandbox preview
├── scripts/
│   └── sync-sandbox.mjs                 # Keeps static/sandbox/ byte-for-byte synced with src/
├── src/
│   ├── index.js                         # All 10 Forge handlers (resolver, 7 actions, 2 triggers)
│   ├── storage.mjs                      # @forge/kvs adapter with automatic in-memory fallback
│   ├── mcp-server.mjs                   # Standalone JSON-RPC 2.0 MCP server (stdio + --http)
│   ├── cli.mjs                          # Terminal compliance & ledger verifier CLI
│   ├── core/
│   │   ├── sha256.mjs                   # FIPS 180-4 SHA-256 + canonical JSON serializer
│   │   ├── regulations.mjs              # 6-framework clause registry (incl. 2026 FDA QMSR)
│   │   ├── drift.mjs                    # Deterministic normative-verb & tolerance drift detector
│   │   └── engine.mjs                   # SOP audit, CAPA gate, ledger verifier, export & agent
│   └── data/
│       └── fixtures.mjs                 # Synthetic demo site ("VeloBio Therapeutics")
├── skills/
│   ├── sop-drift-auditor/SKILL.md       # rovo:skill playbook #1
│   ├── capa-root-cause-reviewer/SKILL.md# rovo:skill playbook #2
│   └── part11-evidence-bundler/SKILL.md # rovo:skill playbook #3
├── static/
│   ├── icons/regulens-mark.svg          # Vector Forge module icon
│   └── sandbox/                         # Custom UI resource & live GitHub Pages app
└── tests/
    ├── core-engine.test.mjs             # SHA-256 vectors, drift, RPN, SoD, tamper, CSV guard
    ├── manifest-and-sync.test.mjs       # Forge 2026 manifest limits, handler/skill/sync checks
    └── mcp-and-server.test.mjs          # JSON-RPC 2.0 stdio + HTTP security tests
```

---

## Quick Start (Local — Zero Dependencies)

Requires **Node.js 22+**.

```bash
git clone https://github.com/xianshishiyitouzhu-blip/regulens-forge.git
cd regulens-forge

# 1. Run the full automated test suite (no npm install required)
npm test

# 2. Run a terminal compliance overview & cryptographic ledger check
npm run audit
node src/cli.mjs drift SOP-MFG-104
node src/cli.mjs capa CAPA-2026-042
node src/cli.mjs verify-ledger

# 3. Launch the interactive web sandbox locally
npm start
# Open http://127.0.0.1:4173/

# 4. Run the standalone JSON-RPC 2.0 MCP server (stdio or loopback HTTP)
npm run mcp
# or: npm run mcp:http  -> http://127.0.0.1:4318/mcp
```

---

## Deploying to Atlassian Cloud with Forge CLI

```bash
# Install Forge runtime packages and CLI (only required for Atlassian Cloud deployment)
npm install -g @forge/cli
npm install @forge/api @forge/kvs

# Authenticate with your Atlassian developer API token
forge login

# Register a unique Forge App ARI (replaces the placeholder UUID in manifest.yml)
forge register

# Validate manifest and deploy to your free Atlassian developer site
forge lint
forge deploy
forge install --product confluence
forge install --product jira-service-management
```

To expose `ReguLens Compliance MCP` (`rovo:mcp`) to external AI clients (Claude, Cursor, VS Code), enable the app under **Atlassian Administration → Apps → Sites → Connected apps** and connect to:

```text
https://mcp.atlassian.com/forge/<YOUR_FORGE_APP_UUID>
```

Or connect locally with zero cloud credentials via stdio:

```json
{
  "mcpServers": {
    "regulens-forge-local": {
      "command": "node",
      "args": ["src/mcp-server.mjs"]
    }
  }
}
```

### Forward-Compatibility Note (`app.rovo` Metadata — Jan 5, 2027)

`manifest.yml` is intentionally validated against the current **`@forge/manifest@13.9.1`** schema (which rejects unknown properties on `app`). Starting **January 5, 2027** (once Atlassian enables top-level `app.rovo` discovery metadata in newer Forge CLI versions), add the following pre-sized block under `app:` (`tag` 8/8 chars, `description` 89/100 chars, combined `keywords` 31/50 chars):

```yaml
app:
  rovo:
    tag: regulens
    description: Audit GxP/FDA/ISO SOP drift, CAPA linkage, e-sign readiness, and Part 11 evidence chains.
    keywords:
      - gxp
      - capa
      - fda-cfr
      - iso13485
      - sop-audit
```

---

## Regulatory & Data Provenance Disclaimer

- All built-in SOPs, CAPA/deviation/change-control tickets, ARIs, user identifiers, and sample attestations belong to **VeloBio Therapeutics (`velobio-demo.atlassian.net`)**, an explicitly **synthetic fictional demonstration workspace**.
- Regulatory clause references include FDA 21 CFR Part 11, FDA 21 CFR Part 820 QMSR (`§§ 820.7, 820.10, 820.35, 820.45`, effective February 2, 2026), ISO 13485:2016, EU MDR (EU) 2017/745, HIPAA 45 CFR §164.312, and EudraLex Annex 11.
- **Not Legal Advice:** ReguLens Forge is an open-source technical compliance assistant intended to support qualified QA/RA professionals. Production GxP deployment requires site-specific Computer System Validation (IQ/OQ/PQ) and legal/regulatory review.
