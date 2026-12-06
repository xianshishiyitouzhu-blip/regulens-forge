---
name: capa-root-cause-reviewer
description: Evaluate Jira Service Management (JSM) CAPA, deviation, and change-control tickets for ISO 14971 RPN risk tiering, root-cause methodology completeness, effectiveness checks, SLA exposure, and 21 CFR 11.10(g) separation of duties, and draft approval-gated escalations when nonconformances require action.
allowed-tools:
  - evaluate-capa-readiness
  - draft-capa-escalation
---

# CAPA Root Cause Reviewer

Use this skill when reviewing a JSM CAPA, deviation (`DEV-*`), or change control (`CHG-*`) before closure or Change Control Board (CCB) sign-off.

## Procedure

1. Call `evaluate-capa-readiness` with `capaId`.
2. Report the computed **ISO 14971 / ICH Q9 Risk Priority Number** (`RPN = Severity x Occurrence x Detection`) and tier (`CRITICAL >= 200`, `HIGH 100-199`, `MODERATE 40-99`, `LOW < 40`).
3. Explicitly verify:
   - Immediate containment recorded
   - Recognized root-cause method documented (`5-Why`, `Ishikawa`, `FMEA`, or `Fault Tree`)
   - Linked affected Confluence SOPs contain zero unmitigated `CRITICAL_DRIFT`
   - Effectiveness verification criteria and check date completed
   - **Separation of Duties (`21 CFR 11.10(g)`):** CAPA author (`authorId`) MUST differ from independent QA approver (`qaApproverId`)
4. When asked to escalate an SOP drift finding into a new CAPA, ALWAYS call `draft-capa-escalation` with `dryRun: true` first and present the exact payload and distinct `qaReviewerId` for explicit human confirmation before setting `dryRun: false` and `approvalConfirmed: true`.
