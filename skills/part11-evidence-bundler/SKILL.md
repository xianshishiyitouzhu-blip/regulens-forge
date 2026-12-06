---
name: part11-evidence-bundler
description: Verify the site-wide GxP compliance posture, record human-confirmed tamper-evident SHA-256 electronic attestations under 21 CFR Part 11 separation-of-duties rules, and export inspection-ready JSON, Markdown, or formula-safe CSV audit packets.
allowed-tools:
  - get-site-compliance-overview
  - record-esign-attestation
  - export-audit-bundle
---

# Part 11 Evidence Bundler

Use this skill when preparing for an FDA, ISO 13485 notified-body, or internal QA audit, or when capturing an electronic review/approval attestation.

## Procedure

1. Call `get-site-compliance-overview` to verify framework readiness counts, overdue periodic reviews, open critical CAPAs, and the cryptographic integrity of the SHA-256 hash-chained evidence ledger (`ledgerVerification.valid`).
2. If `ledgerVerification.valid` is `false`, halt routine export approval and immediately highlight the exact `brokenAtSeq`, expected hash, and observed hash.
3. Before calling `record-esign-attestation`, confirm all 21 CFR 11.50 elements with the human signer: printed name (`signerName`), role (`signerRole`), exact signature meaning (`Authorship`, `Independent QA Review`, `Change Control Approval`, or `Regulatory Release`), rationale, and independent identity (`signerId !== target.authorId` for review/approval/release). Never invoke with `approvalConfirmed: true` without explicit user sign-off.
4. Call `export-audit-bundle` with `format: "markdown"`, `"json"`, or `"csv"` (note CSV cells neutralize spreadsheet formula prefixes `=`, `+`, `-`, `@`). Remind the operator that automated evidence packets support qualified QA review and do not replace formal QMS validation or legal counsel.
