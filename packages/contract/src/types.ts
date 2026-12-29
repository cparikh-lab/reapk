export const EVIDENCE_SCHEMA = "reapk.evidence/2.0" as const;
export const POLICY_SCHEMA = "reapk.policy/1.0" as const;
export const GATE_REPORT_SCHEMA = "reapk.gate-report/1.0" as const;
export const ATLAS_SCHEMA = "reapk.atlas-snapshot/1.0" as const;
export const ANALYZER_NAME = "reapk" as const;
export const ANALYZER_VERSION = "0.1.0" as const;

export const LAYERS = ["zip", "manifest", "dex", "elf", "containers"] as const;
export type LayerName = (typeof LAYERS)[number];

export const GATE_STATUSES = ["pass", "warn", "fail", "unknown", "not_applicable"] as const;
export type GateStatus = (typeof GATE_STATUSES)[number];

export const COVERAGE_STATUSES = ["complete", "partial", "skipped", "failed", "unknown"] as const;
export type CoverageStatus = (typeof COVERAGE_STATUSES)[number];

export const SUBJECT_KINDS = ["apk", "zip_entry", "manifest", "dex", "elf", "abi", "container", "detector"] as const;
export type SubjectKind = (typeof SUBJECT_KINDS)[number];

export const OBFUSCATION_CLASSIFICATIONS = [
  "none_or_d8",
  "r8_proguard_standard",
  "hardened_or_commercial_obfuscator",
  "packed_or_encrypted_dex",
  "unknown",
] as const;
export type ObfuscationClassification = (typeof OBFUSCATION_CLASSIFICATIONS)[number];

export const DETECTION_CONFIDENCE = ["high", "medium", "low"] as const;
export type DetectionConfidence = (typeof DETECTION_CONFIDENCE)[number];

export type Sha256Hex = string;

export interface Target {
  kind: "apk";
  filename?: string;
  sha256: Sha256Hex;
  byte_length: number;
  package?: string | null;
  version_name?: string | null;
  version_code?: number | null;
}

export interface AnalyzerProvenance {
  name: typeof ANALYZER_NAME;
  version: string;
  config_hash: Sha256Hex;
}

export interface EntryHash {
  name: string;
  sha256: Sha256Hex;
  uncompressed_bytes: number;
  compressed_bytes: number;
  method: "stored" | "deflated" | "other";
  occurrence?: number;
}

export interface Provenance {
  apk_sha256: Sha256Hex;
  apk_byte_length: number;
  analyzer: AnalyzerProvenance;
  entries: EntryHash[];
}

export interface LayerCoverage {
  status: CoverageStatus;
  inspected: number;
  total: number;
  notes?: string;
}

export interface Coverage {
  zip: LayerCoverage;
  manifest: LayerCoverage;
  dex: LayerCoverage;
  elf: LayerCoverage;
  containers: LayerCoverage;
}

export interface Subject {
  kind: SubjectKind;
  id: string;
}

export type ObservationScalar = string | number | boolean | null;

export type ObservationObject = {
  [key: string]: ObservationScalar | ObservationScalar[];
};

export type ObservationValue =
  | ObservationScalar
  | ObservationScalar[]
  | ObservationObject
  | ObservationObject[];

export interface Observation {
  id: string;
  metric: string;
  subject: Subject;
  value: ObservationValue;
  unit: string | null;
  basis: "measured" | "derived";
}

export interface Limitation {
  code: string;
  message: string;
  layers: LayerName[];
  observation_ids: string[];
}

export interface EvidenceV2 {
  schema: typeof EVIDENCE_SCHEMA;
  target: Target;
  provenance: Provenance;
  coverage: Coverage;
  observations: Observation[];
  limitations: Limitation[];
}

export interface PolicyCheck {
  id: string;
  required: boolean;
  fail_on: GateStatus[];
}

export interface PolicyThresholds {
  dex_index_warn?: number;
  dex_index_ceiling?: number;
}

export interface Policy {
  schema: typeof POLICY_SCHEMA;
  id: string;
  version: string;
  fail_closed: boolean;
  checks: PolicyCheck[];
  thresholds?: PolicyThresholds;
}

export interface GateCheckResult {
  id: string;
  status: GateStatus;
  message: string;
  observation_ids: string[];
}

export interface GateReport {
  schema: typeof GATE_REPORT_SCHEMA;
  evidence_sha256: Sha256Hex;
  policy_sha256: Sha256Hex;
  policy_id: string;
  status: GateStatus;
  checks: GateCheckResult[];
}

export interface AtlasRecord {
  path: string;
  evidence_sha256: Sha256Hex;
  apk_sha256: Sha256Hex;
  apk_byte_length: number;
  package?: string | null;
  version_name?: string | null;
}

export interface AtlasSnapshot {
  schema: typeof ATLAS_SCHEMA;
  records: AtlasRecord[];
}

export interface ValidationIssue {
  path: string;
  message: string;
}

export interface ValidationResult {
  ok: boolean;
  issues: ValidationIssue[];
}
