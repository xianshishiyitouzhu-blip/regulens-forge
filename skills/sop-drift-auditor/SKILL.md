---
name: sop-drift-auditor
description: Audit a controlled Confluence Standard Operating Procedure (SOP) against GxP/FDA/ISO 13485/EU MDR/HIPAA clauses and detect unauthorized normative-verb weakening or numerical tolerance drift between effective baseline and working draft revisions.
allowed-tools:
  - audit-sop-compliance
  - detect-sop-drift
---

# SOP Drift Auditor

Use this skill whenever a Quality Assurance engineer, Regulatory Affairs lead, or Manufacturing supervisor asks whether a Confluence SOP is inspection-ready or whether draft edits introduce regulatory drift.

## Procedure

1. Call `audit-sop-compliance` with the requested `sopId` (and `referenceDate` when auditing against a specific inspection date).
2. Call `detect-sop-drift` for the same `sopId` (or inline `baselineText` and `draftText` if provided directly by the user).
3. Prioritize findings in strict regulatory severity order:
   - **CRITICAL:** Prohibition reversals (`SHALL NOT` -> `SHALL`), mandatory verbs weakened to discretionary (`SHALL`/`MUST` -> `MAY`), broadened temperature/pressure/sterility acceptance bands, removed controlled tolerances, or deleted mandatory clauses.
   - **HIGH:** `SHALL` weakened to `SHOULD`, shortened sterilization/hold times, removed regulatory citations, or deleted section headings.
   - **MEDIUM / LOW:** Tightened/shifted tolerance values requiring validation review or purely editorial clarifications.
4. State clearly whether a formal Jira Service Management Change Control / CAPA is required (`requiresChangeControl`).
5. Cite exact SHA-256 baseline and draft hashes plus specific clause IDs returned by the tools. Never fabricate citations or declare an audit legally binding.
