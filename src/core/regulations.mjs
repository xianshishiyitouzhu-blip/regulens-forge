/**
 * Deterministic regulatory clause registry for regulated life sciences,
 * medical devices, biotechnology, and healthcare operations.
 *
 * Includes FDA 21 CFR Part 820 QMSR (effective February 2, 2026, incorporating
 * ISO 13485:2016 by reference alongside §§ 820.7, 820.10, 820.35, and 820.45).
 *
 * Disclaimer: Metadata summaries support internal QA readiness tracking and
 * do not constitute formal legal advice or certified QMS validation.
 */

export const FRAMEWORKS = Object.freeze({
  FDA_21CFR11: {
    code: 'FDA_21CFR11',
    shortName: '21 CFR Part 11',
    fullName: 'FDA Electronic Records & Electronic Signatures (21 CFR Part 11)',
    jurisdiction: 'United States (FDA)',
    color: '#0f766e',
  },
  FDA_QMSR: {
    code: 'FDA_QMSR',
    shortName: '21 CFR 820 QMSR',
    fullName: 'FDA Quality Management System Regulation (21 CFR Part 820, eff. Feb 2, 2026)',
    jurisdiction: 'United States (FDA)',
    color: '#1d4ed8',
  },
  ISO_13485: {
    code: 'ISO_13485',
    shortName: 'ISO 13485:2016',
    fullName: 'Medical Devices — Quality Management Systems (ISO 13485:2016)',
    jurisdiction: 'International (ISO)',
    color: '#0369a1',
  },
  EU_MDR: {
    code: 'EU_MDR',
    shortName: 'EU MDR 2017/745',
    fullName: 'European Union Medical Device Regulation (EU) 2017/745',
    jurisdiction: 'European Union',
    color: '#4338ca',
  },
  HIPAA: {
    code: 'HIPAA',
    shortName: 'HIPAA Security',
    fullName: 'HIPAA Security Rule Technical Safeguards (45 CFR §164.312)',
    jurisdiction: 'United States (HHS)',
    color: '#7c3aed',
  },
  EU_ANNEX11: {
    code: 'EU_ANNEX11',
    shortName: 'EU GMP Annex 11',
    fullName: 'EudraLex Volume 4 Annex 11 — Computerised Systems',
    jurisdiction: 'European Union (EMA)',
    color: '#b45309',
  },
});

export const CLAUSES = Object.freeze([
  {
    id: '21-CFR-11.10a',
    citation: '21 CFR §11.10(a)',
    framework: 'FDA_21CFR11',
    title: 'System validation for accuracy, reliability, and consistent performance',
    weight: 14,
    checkType: 'controlledHeader',
  },
  {
    id: '21-CFR-11.10e',
    citation: '21 CFR §11.10(e)',
    framework: 'FDA_21CFR11',
    title: 'Computer-generated, time-stamped, tamper-evident audit trails',
    weight: 16,
    checkType: 'attestationPresent',
  },
  {
    id: '21-CFR-11.10g',
    citation: '21 CFR §11.10(g)',
    framework: 'FDA_21CFR11',
    title: 'Authority checks and separation of duties for authorized individuals',
    weight: 16,
    checkType: 'separationOfDuties',
  },
  {
    id: '21-CFR-11.50a',
    citation: '21 CFR §11.50(a)',
    framework: 'FDA_21CFR11',
    title: 'Signature manifestations (printed name, UTC timestamp, approval meaning)',
    weight: 14,
    checkType: 'attestationPresent',
  },
  {
    id: '21-CFR-820.10',
    citation: '21 CFR §820.10',
    framework: 'FDA_QMSR',
    title: 'QMS requirements aligned with ISO 13485:2016 (IBR per §820.7)',
    weight: 14,
    checkType: 'periodicReview',
  },
  {
    id: '21-CFR-820.35',
    citation: '21 CFR §820.35',
    framework: 'FDA_QMSR',
    title: 'Control of records (complaint, servicing, UDI, confidentiality & retention)',
    weight: 16,
    checkType: 'noCriticalDrift',
  },
  {
    id: '21-CFR-820.45',
    citation: '21 CFR §820.45',
    framework: 'FDA_QMSR',
    title: 'Device labeling and packaging inspection and release controls',
    weight: 12,
    checkType: 'controlledHeader',
  },
  {
    id: 'ISO-13485-4.2.4',
    citation: 'ISO 13485 §4.2.4',
    framework: 'ISO_13485',
    title: 'Control of documents (review, approval, revision identification, change control)',
    weight: 16,
    checkType: 'noCriticalDrift',
  },
  {
    id: 'ISO-13485-6.2',
    citation: 'ISO 13485 §6.2',
    framework: 'ISO_13485',
    title: 'Human resources competence and documented SOP training records',
    weight: 14,
    checkType: 'trainingCoverage',
  },
  {
    id: 'ISO-13485-7.4.1',
    citation: 'ISO 13485 §7.4.1',
    framework: 'ISO_13485',
    title: 'Purchasing process and risk-based supplier qualification criteria',
    weight: 12,
    checkType: 'periodicReview',
  },
  {
    id: 'ISO-13485-7.5.6',
    citation: 'ISO 13485 §7.5.6',
    framework: 'ISO_13485',
    title: 'Validation of processes for production and sterile/cold-chain controls',
    weight: 16,
    checkType: 'noCriticalDrift',
  },
  {
    id: 'ISO-13485-8.5.2',
    citation: 'ISO 13485 §8.5.2',
    framework: 'ISO_13485',
    title: 'Corrective action investigation, verification, and effectiveness check',
    weight: 16,
    checkType: 'capaLinkage',
  },
  {
    id: 'EU-MDR-Art10.9',
    citation: 'EU MDR Art. 10(9)',
    framework: 'EU_MDR',
    title: 'Manufacturer quality management system documentation & clinical evaluation',
    weight: 14,
    checkType: 'periodicReview',
  },
  {
    id: 'EU-MDR-Art87',
    citation: 'EU MDR Art. 87',
    framework: 'EU_MDR',
    title: 'Timely reporting of serious incidents and field safety corrective actions',
    weight: 16,
    checkType: 'trainingCoverage',
  },
  {
    id: 'HIPAA-164.312a1',
    citation: '45 CFR §164.312(a)(1)',
    framework: 'HIPAA',
    title: 'Access control for electronic protected health information (ePHI)',
    weight: 16,
    checkType: 'separationOfDuties',
  },
  {
    id: 'HIPAA-164.312b',
    citation: '45 CFR §164.312(b)',
    framework: 'HIPAA',
    title: 'Audit controls recording and examining ePHI system activity',
    weight: 14,
    checkType: 'attestationPresent',
  },
  {
    id: 'EU-ANNEX11-9',
    citation: 'Annex 11 §9',
    framework: 'EU_ANNEX11',
    title: 'GMP-relevant audit trails noting operator reason for change',
    weight: 14,
    checkType: 'attestationPresent',
  },
  {
    id: 'EU-ANNEX11-12',
    citation: 'Annex 11 §12',
    framework: 'EU_ANNEX11',
    title: 'Physical/logical access controls and periodic review of tolerances',
    weight: 14,
    checkType: 'noCriticalDrift',
  },
]);

export const CLAUSE_BY_ID = new Map(CLAUSES.map((clause) => [clause.id, clause]));

export const VALID_SIGNATURE_MEANINGS = Object.freeze([
  'Authorship',
  'Independent QA Review',
  'Change Control Approval',
  'Regulatory Release',
]);

export const VALID_RCA_METHODS = Object.freeze([
  '5-Why',
  'Ishikawa (Fishbone)',
  'FMEA',
  'Fault Tree Analysis',
]);

export const DEFAULT_REFERENCE_DATE = '2026-12-06';
