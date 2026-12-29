import {
  ATLAS_SCHEMA,
  COVERAGE_STATUSES,
  EVIDENCE_SCHEMA,
  GATE_REPORT_SCHEMA,
  GATE_STATUSES,
  LAYERS,
  POLICY_SCHEMA,
  SUBJECT_KINDS,
  type AtlasSnapshot,
  type CoverageStatus,
  type EvidenceV2,
  type GateReport,
  type GateStatus,
  type LayerName,
  type Policy,
  type SubjectKind,
  type ValidationIssue,
  type ValidationResult,
} from "./types.js";

const SHA256_RE = /^[a-f0-9]{64}$/;
const METRIC_RE = /^[a-z][a-z0-9_.]*$/;
const CODE_RE = /^[A-Z][A-Z0-9_]*$/;

function issue(path: string, message: string): ValidationIssue {
  return { path, message };
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function extraKeys(obj: Record<string, unknown>, allowed: string[], path: string, issues: ValidationIssue[]): void {
  for (const key of Object.keys(obj)) {
    if (!allowed.includes(key)) {
      issues.push(issue(`${path}.${key}`, "unexpected property"));
    }
  }
}

function requireKeys(obj: Record<string, unknown>, keys: string[], path: string, issues: ValidationIssue[]): void {
  for (const key of keys) {
    if (!(key in obj)) {
      issues.push(issue(`${path}.${key}`, "missing required property"));
    }
  }
}

function expectString(value: unknown, path: string, issues: ValidationIssue[], min = 0): value is string {
  if (typeof value !== "string") {
    issues.push(issue(path, "expected string"));
    return false;
  }
  if (value.length < min) {
    issues.push(issue(path, `expected string of length >= ${min}`));
    return false;
  }
  return true;
}

function expectInteger(value: unknown, path: string, issues: ValidationIssue[], min?: number): value is number {
  if (typeof value !== "number" || !Number.isInteger(value)) {
    issues.push(issue(path, "expected integer"));
    return false;
  }
  if (min !== undefined && value < min) {
    issues.push(issue(path, `expected integer >= ${min}`));
    return false;
  }
  return true;
}

function expectSha256(value: unknown, path: string, issues: ValidationIssue[]): boolean {
  if (!expectString(value, path, issues)) {
    return false;
  }
  if (!SHA256_RE.test(value)) {
    issues.push(issue(path, "expected lowercase SHA-256 hex"));
    return false;
  }
  return true;
}

function expectEnum<T extends string>(
  value: unknown,
  allowed: readonly T[],
  path: string,
  issues: ValidationIssue[],
): value is T {
  if (typeof value !== "string" || !allowed.includes(value as T)) {
    issues.push(issue(path, `expected one of ${allowed.join(", ")}`));
    return false;
  }
  return true;
}

function isObservationScalar(value: unknown): boolean {
  return value === null || typeof value === "string" || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value));
}

function validateObservationObject(value: unknown, path: string, issues: ValidationIssue[]): void {
  if (!isObject(value)) {
    issues.push(issue(path, "expected object"));
    return;
  }
  for (const [key, item] of Object.entries(value)) {
    if (!/^[A-Za-z][A-Za-z0-9_]*$/.test(key)) {
      issues.push(issue(`${path}.${key}`, "expected object key"));
    }
    if (isObservationScalar(item)) {
      continue;
    }
    if (Array.isArray(item)) {
      item.forEach((entry, i) => {
        if (!isObservationScalar(entry)) {
          issues.push(issue(`${path}.${key}[${i}]`, "expected string, number, boolean, or null"));
        }
      });
      continue;
    }
    issues.push(issue(`${path}.${key}`, "expected scalar or array of scalars"));
  }
}

function validateObservationValue(value: unknown, path: string, issues: ValidationIssue[]): void {
  if (isObservationScalar(value)) {
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => {
      if (isObservationScalar(item)) {
        return;
      }
      if (isObject(item)) {
        validateObservationObject(item, `${path}[${i}]`, issues);
        return;
      }
      issues.push(issue(`${path}[${i}]`, "expected scalar or object"));
    });
    return;
  }
  if (isObject(value)) {
    validateObservationObject(value, path, issues);
    return;
  }
  issues.push(issue(path, "expected string, number, boolean, null, object, or array"));
}

function validateLayerCoverage(value: unknown, path: string, issues: ValidationIssue[]): void {
  if (!isObject(value)) {
    issues.push(issue(path, "expected object"));
    return;
  }
  extraKeys(value, ["status", "inspected", "total", "notes"], path, issues);
  requireKeys(value, ["status", "inspected", "total"], path, issues);
  expectEnum(value.status, COVERAGE_STATUSES, `${path}.status`, issues);
  expectInteger(value.inspected, `${path}.inspected`, issues, 0);
  expectInteger(value.total, `${path}.total`, issues, 0);
  if ("notes" in value && value.notes !== undefined) {
    expectString(value.notes, `${path}.notes`, issues);
  }
}

export function validateEvidence(value: unknown): ValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isObject(value)) {
    return { ok: false, issues: [issue("$", "expected object")] };
  }
  extraKeys(value, ["schema", "target", "provenance", "coverage", "observations", "limitations"], "$", issues);
  requireKeys(value, ["schema", "target", "provenance", "coverage", "observations", "limitations"], "$", issues);
  if (value.schema !== EVIDENCE_SCHEMA) {
    issues.push(issue("$.schema", `expected ${EVIDENCE_SCHEMA}`));
  }

  if (isObject(value.target)) {
    const t = value.target;
    extraKeys(t, ["kind", "filename", "sha256", "byte_length", "package", "version_name", "version_code"], "$.target", issues);
    requireKeys(t, ["kind", "sha256", "byte_length"], "$.target", issues);
    if (t.kind !== "apk") {
      issues.push(issue("$.target.kind", "expected apk"));
    }
    expectSha256(t.sha256, "$.target.sha256", issues);
    expectInteger(t.byte_length, "$.target.byte_length", issues, 0);
    if ("filename" in t && t.filename !== undefined) {
      expectString(t.filename, "$.target.filename", issues, 1);
    }
    if ("package" in t && t.package !== undefined && t.package !== null) {
      expectString(t.package, "$.target.package", issues);
    }
    if ("version_name" in t && t.version_name !== undefined && t.version_name !== null) {
      expectString(t.version_name, "$.target.version_name", issues);
    }
    if ("version_code" in t && t.version_code !== undefined && t.version_code !== null) {
      expectInteger(t.version_code, "$.target.version_code", issues);
    }
  } else if ("target" in value) {
    issues.push(issue("$.target", "expected object"));
  }

  if (isObject(value.provenance)) {
    const p = value.provenance;
    extraKeys(p, ["apk_sha256", "apk_byte_length", "analyzer", "entries"], "$.provenance", issues);
    requireKeys(p, ["apk_sha256", "apk_byte_length", "analyzer", "entries"], "$.provenance", issues);
    expectSha256(p.apk_sha256, "$.provenance.apk_sha256", issues);
    expectInteger(p.apk_byte_length, "$.provenance.apk_byte_length", issues, 0);
    if (isObject(p.analyzer)) {
      extraKeys(p.analyzer, ["name", "version", "config_hash"], "$.provenance.analyzer", issues);
      requireKeys(p.analyzer, ["name", "version", "config_hash"], "$.provenance.analyzer", issues);
      if (p.analyzer.name !== "reapk") {
        issues.push(issue("$.provenance.analyzer.name", "expected reapk"));
      }
      expectString(p.analyzer.version, "$.provenance.analyzer.version", issues, 1);
      expectSha256(p.analyzer.config_hash, "$.provenance.analyzer.config_hash", issues);
    } else if ("analyzer" in p) {
      issues.push(issue("$.provenance.analyzer", "expected object"));
    }
    if (Array.isArray(p.entries)) {
      p.entries.forEach((entry, i) => {
        const path = `$.provenance.entries[${i}]`;
        if (!isObject(entry)) {
          issues.push(issue(path, "expected object"));
          return;
        }
        extraKeys(entry, ["name", "sha256", "uncompressed_bytes", "compressed_bytes", "method", "occurrence"], path, issues);
        requireKeys(entry, ["name", "sha256", "uncompressed_bytes", "compressed_bytes", "method"], path, issues);
        expectString(entry.name, `${path}.name`, issues);
        expectSha256(entry.sha256, `${path}.sha256`, issues);
        expectInteger(entry.uncompressed_bytes, `${path}.uncompressed_bytes`, issues, 0);
        expectInteger(entry.compressed_bytes, `${path}.compressed_bytes`, issues, 0);
        expectEnum(entry.method, ["stored", "deflated", "other"] as const, `${path}.method`, issues);
        if ("occurrence" in entry && entry.occurrence !== undefined) {
          expectInteger(entry.occurrence, `${path}.occurrence`, issues, 0);
        }
      });
    } else if ("entries" in p) {
      issues.push(issue("$.provenance.entries", "expected array"));
    }
  } else if ("provenance" in value) {
    issues.push(issue("$.provenance", "expected object"));
  }

  if (isObject(value.coverage)) {
    extraKeys(value.coverage, [...LAYERS], "$.coverage", issues);
    requireKeys(value.coverage, [...LAYERS], "$.coverage", issues);
    for (const layer of LAYERS) {
      if (layer in value.coverage) {
        validateLayerCoverage(value.coverage[layer], `$.coverage.${layer}`, issues);
      }
    }
  } else if ("coverage" in value) {
    issues.push(issue("$.coverage", "expected object"));
  }

  const observationIds = new Set<string>();
  if (Array.isArray(value.observations)) {
    value.observations.forEach((obs, i) => {
      const path = `$.observations[${i}]`;
      if (!isObject(obs)) {
        issues.push(issue(path, "expected object"));
        return;
      }
      extraKeys(obs, ["id", "metric", "subject", "value", "unit", "basis"], path, issues);
      requireKeys(obs, ["id", "metric", "subject", "value", "unit", "basis"], path, issues);
      if (expectString(obs.id, `${path}.id`, issues, 1)) {
        if (observationIds.has(obs.id)) {
          issues.push(issue(`${path}.id`, "duplicate observation id"));
        }
        observationIds.add(obs.id);
      }
      if (expectString(obs.metric, `${path}.metric`, issues, 1) && !METRIC_RE.test(obs.metric)) {
        issues.push(issue(`${path}.metric`, "expected stable metric id"));
      }
      if (isObject(obs.subject)) {
        extraKeys(obs.subject, ["kind", "id"], `${path}.subject`, issues);
        requireKeys(obs.subject, ["kind", "id"], `${path}.subject`, issues);
        expectEnum(obs.subject.kind, SUBJECT_KINDS, `${path}.subject.kind`, issues);
        expectString(obs.subject.id, `${path}.subject.id`, issues, 1);
      } else if ("subject" in obs) {
        issues.push(issue(`${path}.subject`, "expected object"));
      }
      if ("value" in obs) {
        validateObservationValue(obs.value, `${path}.value`, issues);
      }
      if (obs.unit !== null) {
        expectString(obs.unit, `${path}.unit`, issues);
      }
      expectEnum(obs.basis, ["measured", "derived"] as const, `${path}.basis`, issues);
    });
  } else if ("observations" in value) {
    issues.push(issue("$.observations", "expected array"));
  }

  if (Array.isArray(value.limitations)) {
    value.limitations.forEach((lim, i) => {
      const path = `$.limitations[${i}]`;
      if (!isObject(lim)) {
        issues.push(issue(path, "expected object"));
        return;
      }
      extraKeys(lim, ["code", "message", "layers", "observation_ids"], path, issues);
      requireKeys(lim, ["code", "message", "layers", "observation_ids"], path, issues);
      if (expectString(lim.code, `${path}.code`, issues, 1) && !CODE_RE.test(lim.code)) {
        issues.push(issue(`${path}.code`, "expected machine-readable limitation code"));
      }
      expectString(lim.message, `${path}.message`, issues, 1);
      if (Array.isArray(lim.layers)) {
        lim.layers.forEach((layer, j) => {
          expectEnum(layer, LAYERS, `${path}.layers[${j}]`, issues);
        });
      } else if ("layers" in lim) {
        issues.push(issue(`${path}.layers`, "expected array"));
      }
      if (Array.isArray(lim.observation_ids)) {
        lim.observation_ids.forEach((id, j) => {
          if (expectString(id, `${path}.observation_ids[${j}]`, issues, 1) && observationIds.size > 0 && !observationIds.has(id)) {
            issues.push(issue(`${path}.observation_ids[${j}]`, "unknown observation id"));
          }
        });
      } else if ("observation_ids" in lim) {
        issues.push(issue(`${path}.observation_ids`, "expected array"));
      }
    });
  } else if ("limitations" in value) {
    issues.push(issue("$.limitations", "expected array"));
  }

  if (isObject(value.target) && isObject(value.provenance)) {
    if (typeof value.target.sha256 === "string" && typeof value.provenance.apk_sha256 === "string" && value.target.sha256 !== value.provenance.apk_sha256) {
      issues.push(issue("$.provenance.apk_sha256", "must match target.sha256"));
    }
    if (typeof value.target.byte_length === "number" && typeof value.provenance.apk_byte_length === "number" && value.target.byte_length !== value.provenance.apk_byte_length) {
      issues.push(issue("$.provenance.apk_byte_length", "must match target.byte_length"));
    }
  }

  return { ok: issues.length === 0, issues };
}

export function validatePolicy(value: unknown): ValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isObject(value)) {
    return { ok: false, issues: [issue("$", "expected object")] };
  }
  extraKeys(value, ["schema", "id", "version", "fail_closed", "checks", "thresholds"], "$", issues);
  requireKeys(value, ["schema", "id", "version", "fail_closed", "checks"], "$", issues);
  if (value.schema !== POLICY_SCHEMA) {
    issues.push(issue("$.schema", `expected ${POLICY_SCHEMA}`));
  }
  expectString(value.id, "$.id", issues, 1);
  expectString(value.version, "$.version", issues, 1);
  if (typeof value.fail_closed !== "boolean") {
    issues.push(issue("$.fail_closed", "expected boolean"));
  }
  if ("thresholds" in value && value.thresholds !== undefined) {
    if (!isObject(value.thresholds)) {
      issues.push(issue("$.thresholds", "expected object"));
    } else {
      extraKeys(value.thresholds, ["dex_index_warn", "dex_index_ceiling"], "$.thresholds", issues);
      if ("dex_index_warn" in value.thresholds && value.thresholds.dex_index_warn !== undefined) {
        expectInteger(value.thresholds.dex_index_warn, "$.thresholds.dex_index_warn", issues, 0);
      }
      if ("dex_index_ceiling" in value.thresholds && value.thresholds.dex_index_ceiling !== undefined) {
        expectInteger(value.thresholds.dex_index_ceiling, "$.thresholds.dex_index_ceiling", issues, 1);
      }
    }
  }
  if (Array.isArray(value.checks)) {
    if (value.checks.length < 1) {
      issues.push(issue("$.checks", "expected at least one check"));
    }
    value.checks.forEach((check, i) => {
      const path = `$.checks[${i}]`;
      if (!isObject(check)) {
        issues.push(issue(path, "expected object"));
        return;
      }
      extraKeys(check, ["id", "required", "fail_on"], path, issues);
      requireKeys(check, ["id", "required", "fail_on"], path, issues);
      expectString(check.id, `${path}.id`, issues, 1);
      if (typeof check.required !== "boolean") {
        issues.push(issue(`${path}.required`, "expected boolean"));
      }
      if (Array.isArray(check.fail_on)) {
        check.fail_on.forEach((status, j) => {
          expectEnum(status, GATE_STATUSES, `${path}.fail_on[${j}]`, issues);
        });
      } else if ("fail_on" in check) {
        issues.push(issue(`${path}.fail_on`, "expected array"));
      }
    });
  } else if ("checks" in value) {
    issues.push(issue("$.checks", "expected array"));
  }
  return { ok: issues.length === 0, issues };
}

export function validateGateReport(value: unknown): ValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isObject(value)) {
    return { ok: false, issues: [issue("$", "expected object")] };
  }
  extraKeys(value, ["schema", "evidence_sha256", "policy_sha256", "policy_id", "status", "checks"], "$", issues);
  requireKeys(value, ["schema", "evidence_sha256", "policy_sha256", "policy_id", "status", "checks"], "$", issues);
  if (value.schema !== GATE_REPORT_SCHEMA) {
    issues.push(issue("$.schema", `expected ${GATE_REPORT_SCHEMA}`));
  }
  expectSha256(value.evidence_sha256, "$.evidence_sha256", issues);
  expectSha256(value.policy_sha256, "$.policy_sha256", issues);
  expectString(value.policy_id, "$.policy_id", issues, 1);
  expectEnum(value.status, GATE_STATUSES, "$.status", issues);
  if (Array.isArray(value.checks)) {
    value.checks.forEach((check, i) => {
      const path = `$.checks[${i}]`;
      if (!isObject(check)) {
        issues.push(issue(path, "expected object"));
        return;
      }
      extraKeys(check, ["id", "status", "message", "observation_ids"], path, issues);
      requireKeys(check, ["id", "status", "message", "observation_ids"], path, issues);
      expectString(check.id, `${path}.id`, issues, 1);
      expectEnum(check.status, GATE_STATUSES, `${path}.status`, issues);
      expectString(check.message, `${path}.message`, issues);
      if (Array.isArray(check.observation_ids)) {
        check.observation_ids.forEach((id, j) => expectString(id, `${path}.observation_ids[${j}]`, issues));
      } else if ("observation_ids" in check) {
        issues.push(issue(`${path}.observation_ids`, "expected array"));
      }
    });
  } else if ("checks" in value) {
    issues.push(issue("$.checks", "expected array"));
  }
  return { ok: issues.length === 0, issues };
}

export function validateAtlasSnapshot(value: unknown): ValidationResult {
  const issues: ValidationIssue[] = [];
  if (!isObject(value)) {
    return { ok: false, issues: [issue("$", "expected object")] };
  }
  extraKeys(value, ["schema", "records"], "$", issues);
  requireKeys(value, ["schema", "records"], "$", issues);
  if (value.schema !== ATLAS_SCHEMA) {
    issues.push(issue("$.schema", `expected ${ATLAS_SCHEMA}`));
  }
  if (Array.isArray(value.records)) {
    value.records.forEach((record, i) => {
      const path = `$.records[${i}]`;
      if (!isObject(record)) {
        issues.push(issue(path, "expected object"));
        return;
      }
      extraKeys(record, ["path", "evidence_sha256", "apk_sha256", "apk_byte_length", "package", "version_name"], path, issues);
      requireKeys(record, ["path", "evidence_sha256", "apk_sha256", "apk_byte_length"], path, issues);
      expectString(record.path, `${path}.path`, issues, 1);
      expectSha256(record.evidence_sha256, `${path}.evidence_sha256`, issues);
      expectSha256(record.apk_sha256, `${path}.apk_sha256`, issues);
      expectInteger(record.apk_byte_length, `${path}.apk_byte_length`, issues, 0);
      if ("package" in record && record.package !== undefined && record.package !== null) {
        expectString(record.package, `${path}.package`, issues);
      }
      if ("version_name" in record && record.version_name !== undefined && record.version_name !== null) {
        expectString(record.version_name, `${path}.version_name`, issues);
      }
    });
  } else if ("records" in value) {
    issues.push(issue("$.records", "expected array"));
  }
  return { ok: issues.length === 0, issues };
}

export function assertEvidence(value: unknown): asserts value is EvidenceV2 {
  const result = validateEvidence(value);
  if (!result.ok) {
    throw new Error(result.issues.map((i) => `${i.path}: ${i.message}`).join("; "));
  }
}

export function asPolicy(value: unknown): Policy {
  const result = validatePolicy(value);
  if (!result.ok) {
    throw new Error(result.issues.map((i) => `${i.path}: ${i.message}`).join("; "));
  }
  return value as Policy;
}

export function asGateReport(value: unknown): GateReport {
  const result = validateGateReport(value);
  if (!result.ok) {
    throw new Error(result.issues.map((i) => `${i.path}: ${i.message}`).join("; "));
  }
  return value as GateReport;
}

export function asAtlasSnapshot(value: unknown): AtlasSnapshot {
  const result = validateAtlasSnapshot(value);
  if (!result.ok) {
    throw new Error(result.issues.map((i) => `${i.path}: ${i.message}`).join("; "));
  }
  return value as AtlasSnapshot;
}

export type { CoverageStatus, GateStatus, LayerName, SubjectKind };
