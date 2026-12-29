import {
  GATE_REPORT_SCHEMA,
  hashCanonical,
  validateEvidence,
  type EvidenceV2,
  type GateCheckResult,
  type GateReport,
  type GateStatus,
  type Observation,
  type Policy,
} from "../../contract/src/index.js";
import { DEX_INDEX_CEILING, DEX_INDEX_WARN } from "./limits.js";

function dexWarnThreshold(policy?: Policy): number {
  return policy?.thresholds?.dex_index_warn ?? DEX_INDEX_WARN;
}

function dexCeiling(policy?: Policy): number {
  return policy?.thresholds?.dex_index_ceiling ?? DEX_INDEX_CEILING;
}

function observationsByMetric(evidence: EvidenceV2, metric: string): Observation[] {
  return evidence.observations.filter((o) => o.metric === metric);
}

function firstValue(evidence: EvidenceV2, metric: string): Observation | undefined {
  return evidence.observations.find((o) => o.metric === metric);
}

function idsOf(obs: Observation[]): string[] {
  return obs.map((o) => o.id);
}

export function checkSchemaValid(evidence: unknown): GateCheckResult {
  const result = validateEvidence(evidence);
  return {
    id: "schema_valid",
    status: result.ok ? "pass" : "fail",
    message: result.ok ? "Evidence matches reapk.evidence/2.0." : result.issues.map((i) => `${i.path}: ${i.message}`).join("; "),
    observation_ids: [],
  };
}

export function checkProvenanceComplete(evidence: EvidenceV2): GateCheckResult {
  const p = evidence.provenance;
  const ok =
    Boolean(p.apk_sha256) &&
    p.apk_byte_length >= 0 &&
    p.analyzer.name === "reapk" &&
    Boolean(p.analyzer.version) &&
    Boolean(p.analyzer.config_hash) &&
    Array.isArray(p.entries);
  return {
    id: "provenance_complete",
    status: ok ? "pass" : "fail",
    message: ok
      ? "Provenance includes APK hash, byte length, analyzer identity, config hash, and entry hashes."
      : "Provenance is missing required fields.",
    observation_ids: [],
  };
}

export function checkHashesMatch(evidence: EvidenceV2): GateCheckResult {
  const match =
    evidence.target.sha256 === evidence.provenance.apk_sha256 &&
    evidence.target.byte_length === evidence.provenance.apk_byte_length &&
    /^[a-f0-9]{64}$/.test(evidence.provenance.analyzer.config_hash);
  const entryHashesOk = evidence.provenance.entries.every((e) => /^[a-f0-9]{64}$/.test(e.sha256));
  const ok = match && entryHashesOk;
  return {
    id: "hashes_match",
    status: ok ? "pass" : "fail",
    message: ok ? "Target hashes match provenance and entry hashes are well formed." : "Hash mismatch or malformed hash.",
    observation_ids: [],
  };
}

export function checkSixteenKb(evidence: EvidenceV2): GateCheckResult {
  const extract = firstValue(evidence, "manifest.extract_native_libs");
  const origin = firstValue(evidence, "manifest.extract_native_libs_origin");
  const packed = firstValue(evidence, "container.packed_native_uninspected");
  const elf64 = evidence.observations.filter((o) => o.metric === "elf.library.class" && o.value === 64);
  const pt = evidence.observations.filter((o) => o.metric === "elf.library.pt_load_16kb");
  const storedAlign = evidence.observations.filter((o) => o.metric === "zip.entry.stored_aligned_16kb");
  const related = [...(extract ? [extract] : []), ...(origin ? [origin] : []), ...(packed ? [packed] : []), ...pt, ...storedAlign];

  if (packed?.value === true) {
    return {
      id: "sixteen_kb_readiness",
      status: "unknown",
      message:
        "A packed native library container is present and its inner ELF libraries cannot be inspected statically, so 16 KB readiness cannot pass.",
      observation_ids: idsOf(related),
    };
  }

  if (!extract || extract.value === null) {
    const splitMissing = origin?.value === "not_declared_in_split";
    return {
      id: "sixteen_kb_readiness",
      status: "unknown",
      message: splitMissing
        ? "extractNativeLibs is not declared in this split APK. Supply --base so the value can be inherited from the base APK."
        : "extractNativeLibs is missing, so 16 KB ZIP extraction policy cannot be decided.",
      observation_ids: idsOf(related),
    };
  }

  const elf64Ids = new Set(elf64.map((o) => o.subject.id));
  const elf64Pt = pt.filter((o) => elf64Ids.has(o.subject.id));
  if (elf64Pt.some((o) => o.value === "unknown")) {
    return {
      id: "sixteen_kb_readiness",
      status: "unknown",
      message: "One or more ELF64 libraries have unknown PT_LOAD 16 KB status.",
      observation_ids: idsOf(related),
    };
  }
  if (elf64Pt.some((o) => o.value === false)) {
    return {
      id: "sixteen_kb_readiness",
      status: "fail",
      message: "One or more ELF64 libraries have PT_LOAD segments that are not 16 KB aligned.",
      observation_ids: idsOf(related),
    };
  }

  if (extract.value === false) {
    if (storedAlign.length === 0 && elf64.length > 0) {
      return {
        id: "sixteen_kb_readiness",
        status: "unknown",
        message: "extractNativeLibs is false but no stored native ZIP alignment observations were recorded.",
        observation_ids: idsOf(related),
      };
    }
    if (storedAlign.some((o) => o.value !== true)) {
      return {
        id: "sixteen_kb_readiness",
        status: "fail",
        message: "extractNativeLibs is false and one or more stored native libraries are not 16 KB ZIP aligned.",
        observation_ids: idsOf(related),
      };
    }
    const deflated = firstValue(evidence, "zip.native.deflated_count");
    if (deflated && typeof deflated.value === "number" && deflated.value > 0) {
      return {
        id: "sixteen_kb_readiness",
        status: "fail",
        message: "extractNativeLibs is false but one or more native libraries are deflated.",
        observation_ids: idsOf([deflated, ...related]),
      };
    }
  }

  return {
    id: "sixteen_kb_readiness",
    status: "pass",
    message:
      extract.value === true
        ? "extractNativeLibs is true; ELF64 PT_LOAD segments meet 16 KB requirements."
        : "extractNativeLibs is false; stored native libraries and ELF64 PT_LOAD segments meet 16 KB requirements.",
    observation_ids: idsOf(related),
  };
}

export function checkDexBudget(evidence: EvidenceV2, policy?: Policy): GateCheckResult {
  const rootDex = evidence.observations.filter((o) => o.metric === "dex.file.role" && o.value === "root");
  const rootCount = firstValue(evidence, "dex.root.count");
  const parseFailed = evidence.limitations.some((lim) => lim.code === "DEX_PARSE_FAILED");
  if (
    evidence.coverage.dex.status === "failed" ||
    evidence.coverage.dex.status === "unknown" ||
    evidence.coverage.dex.status === "partial" ||
    parseFailed
  ) {
    return {
      id: "dex_budget_headroom",
      status: "unknown",
      message: "DEX coverage is incomplete because one or more DEX files failed to parse.",
      observation_ids: idsOf(rootDex),
    };
  }
  if (rootDex.length === 0) {
    if (rootCount && typeof rootCount.value === "number" && rootCount.value > 0) {
      return {
        id: "dex_budget_headroom",
        status: "unknown",
        message: "Root DEX files were present but none were inspected.",
        observation_ids: idsOf([rootCount]),
      };
    }
    return {
      id: "dex_budget_headroom",
      status: "not_applicable",
      message: "No root classes*.dex files were found.",
      observation_ids: idsOf(observationsByMetric(evidence, "dex.root.count")),
    };
  }
  const countMetrics = ["dex.file.type_ids", "dex.file.proto_ids", "dex.file.field_ids", "dex.file.method_ids"];
  const rootIds = new Set(rootDex.map((o) => o.subject.id));
  const counts = evidence.observations.filter((o) => countMetrics.includes(o.metric) && rootIds.has(o.subject.id));
  const related = [...rootDex, ...counts];
  if (counts.some((o) => typeof o.value !== "number")) {
    return {
      id: "dex_budget_headroom",
      status: "unknown",
      message: "DEX index counts are missing.",
      observation_ids: idsOf(related),
    };
  }
  const ceiling = dexCeiling(policy);
  const warnAt = dexWarnThreshold(policy);
  const max = Math.max(...counts.map((o) => o.value as number));
  if (max > ceiling) {
    return {
      id: "dex_budget_headroom",
      status: "fail",
      message: `A root DEX 16-bit index count exceeded the ceiling of ${ceiling}.`,
      observation_ids: idsOf(related),
    };
  }
  if (max >= warnAt) {
    return {
      id: "dex_budget_headroom",
      status: "warn",
      message: `A root DEX 16-bit index count is at or above the warning threshold of ${warnAt}.`,
      observation_ids: idsOf(related),
    };
  }
  return {
    id: "dex_budget_headroom",
    status: "pass",
    message: "Root DEX 16-bit index counts are below the warning threshold.",
    observation_ids: idsOf(related),
  };
}

export function checkJniConsistency(evidence: EvidenceV2): GateCheckResult {
  const libs = evidence.observations.filter((o) => o.metric === "elf.library.java_exports_defined_count");
  if (evidence.coverage.elf.status === "failed") {
    return {
      id: "jni_consistency",
      status: "unknown",
      message: "ELF coverage failed.",
      observation_ids: idsOf(libs),
    };
  }
  if (libs.length === 0) {
    return {
      id: "jni_consistency",
      status: "not_applicable",
      message: "No native libraries were inspected.",
      observation_ids: [],
    };
  }
  const undefinedCounts = evidence.observations.filter((o) => o.metric === "elf.library.java_exports_undefined_count");
  const byAbi = new Map<string, Map<string, number>>();
  for (const obs of libs) {
    const m = /^lib\/([^/]+)\/([^/]+)$/.exec(obs.subject.id);
    if (!m) continue;
    const abi = m[1]!;
    const lib = m[2]!;
    if (!byAbi.has(abi)) byAbi.set(abi, new Map());
    byAbi.get(abi)!.set(lib, typeof obs.value === "number" ? obs.value : -1);
  }
  const abis = [...byAbi.keys()].sort();
  if (abis.length > 1) {
    const baseline = byAbi.get(abis[0]!)!;
    for (const abi of abis.slice(1)) {
      const other = byAbi.get(abi)!;
      const names = new Set([...baseline.keys(), ...other.keys()]);
      for (const name of names) {
        if ((baseline.get(name) ?? null) !== (other.get(name) ?? null)) {
          return {
            id: "jni_consistency",
            status: "warn",
            message: "Defined Java_* export counts differ across ABIs.",
            observation_ids: idsOf([...libs, ...undefinedCounts]),
          };
        }
      }
    }
  }
  if (undefinedCounts.some((o) => typeof o.value === "number" && o.value > 0)) {
    return {
      id: "jni_consistency",
      status: "warn",
      message: "Undefined Java_* dynamic symbols are present. Only defined exports are counted as JNI implementations.",
      observation_ids: idsOf([...libs, ...undefinedCounts]),
    };
  }
  return {
    id: "jni_consistency",
    status: "pass",
    message: "Defined Java_* exports are consistent across inspected ABIs.",
    observation_ids: idsOf([...libs, ...undefinedCounts]),
  };
}

export function checkNativeHygiene(evidence: EvidenceV2): GateCheckResult {
  const hygiene = evidence.observations.filter((o) => o.metric === "elf.library.symtab_hygiene");
  const abiMatch = evidence.observations.filter((o) => o.metric === "elf.library.abi_match");
  if (evidence.coverage.elf.status === "failed" || evidence.coverage.elf.status === "partial") {
    return {
      id: "native_hygiene",
      status: evidence.coverage.elf.status === "failed" ? "unknown" : "warn",
      message: "Native library coverage is incomplete.",
      observation_ids: idsOf([...hygiene, ...abiMatch]),
    };
  }
  if (hygiene.length === 0) {
    return {
      id: "native_hygiene",
      status: "not_applicable",
      message: "No native libraries were inspected.",
      observation_ids: [],
    };
  }
  if (abiMatch.some((o) => o.value === false)) {
    return {
      id: "native_hygiene",
      status: "fail",
      message: "One or more libraries have an ELF class or machine that does not match the ABI directory.",
      observation_ids: idsOf([...hygiene, ...abiMatch]),
    };
  }
  if (abiMatch.some((o) => o.value === null)) {
    return {
      id: "native_hygiene",
      status: "unknown",
      message: "ABI match could not be determined for one or more libraries.",
      observation_ids: idsOf([...hygiene, ...abiMatch]),
    };
  }
  if (hygiene.some((o) => o.value === "unknown" || o.value === "sectionless_unknown")) {
    return {
      id: "native_hygiene",
      status: "unknown",
      message: "One or more libraries have unknown .symtab hygiene because section headers are missing.",
      observation_ids: idsOf(hygiene),
    };
  }
  if (hygiene.some((o) => o.value === "retained_symtab")) {
    return {
      id: "native_hygiene",
      status: "warn",
      message: "One or more libraries retain a .symtab with more than a residual stub.",
      observation_ids: idsOf(hygiene),
    };
  }
  return {
    id: "native_hygiene",
    status: "pass",
    message: "Native libraries are ABI-matched and .symtab hygiene is stripped_clean or residual_stub.",
    observation_ids: idsOf([...hygiene, ...abiMatch]),
  };
}

export function checkContainerCoverage(evidence: EvidenceV2): GateCheckResult {
  const complete = firstValue(evidence, "container.native_coverage_complete");
  const detected = firstValue(evidence, "container.detected_count");
  if (!complete || !detected) {
    return {
      id: "container_coverage",
      status: "unknown",
      message: "Container coverage observations are missing.",
      observation_ids: [],
    };
  }
  if (complete.value === true) {
    return {
      id: "container_coverage",
      status: "pass",
      message: "No inferred containers were detected and native libraries were inspected.",
      observation_ids: idsOf([complete, detected]),
    };
  }
  return {
    id: "container_coverage",
    status: "warn",
    message: "Inferred containers or incomplete native inspection mean full native coverage cannot be claimed.",
    observation_ids: idsOf([complete, detected]),
  };
}

const CHECKS: Record<string, (evidence: EvidenceV2, raw: unknown, policy: Policy) => GateCheckResult> = {
  schema_valid: (_e, raw) => checkSchemaValid(raw),
  provenance_complete: (e) => checkProvenanceComplete(e),
  hashes_match: (e) => checkHashesMatch(e),
  sixteen_kb_readiness: (e) => checkSixteenKb(e),
  dex_budget_headroom: (e, _raw, policy) => checkDexBudget(e, policy),
  jni_consistency: (e) => checkJniConsistency(e),
  native_hygiene: (e) => checkNativeHygiene(e),
  container_coverage: (e) => checkContainerCoverage(e),
};

function worse(a: GateStatus, b: GateStatus): GateStatus {
  const rank: Record<GateStatus, number> = {
    fail: 5,
    unknown: 4,
    warn: 3,
    pass: 2,
    not_applicable: 1,
  };
  return rank[a] >= rank[b] ? a : b;
}

export function evaluatePolicy(evidenceRaw: unknown, policy: Policy): GateReport {
  const schema = checkSchemaValid(evidenceRaw);
  const evidence = evidenceRaw as EvidenceV2;
  const checks: GateCheckResult[] = [];
  for (const spec of policy.checks) {
    const fn = CHECKS[spec.id];
    if (!fn) {
      checks.push({
        id: spec.id,
        status: "unknown",
        message: `Unknown check id ${spec.id}.`,
        observation_ids: [],
      });
      continue;
    }
    if (spec.id !== "schema_valid" && !schema.status.startsWith("p")) {
      checks.push({
        id: spec.id,
        status: "unknown",
        message: "Skipped because evidence schema is invalid.",
        observation_ids: [],
      });
      continue;
    }
    checks.push(fn(evidence, evidenceRaw, policy));
  }

  let status: GateStatus = "pass";
  for (const spec of policy.checks) {
    const result = checks.find((c) => c.id === spec.id);
    if (!result) continue;
    if (spec.required) {
      status = worse(status, result.status === "not_applicable" ? "pass" : result.status);
    } else if (result.status === "fail" || result.status === "warn" || result.status === "unknown") {
      status = worse(status, "warn");
    }
  }

  return {
    schema: GATE_REPORT_SCHEMA,
    evidence_sha256: hashCanonical(evidenceRaw),
    policy_sha256: hashCanonical(policy),
    policy_id: policy.id,
    status,
    checks,
  };
}

export function policyExitCode(report: GateReport, policy: Policy): number {
  for (const spec of policy.checks) {
    const result = report.checks.find((c) => c.id === spec.id);
    if (!result) {
      if (spec.required) return 4;
      continue;
    }
    if (spec.required && result.status === "unknown") {
      return 4;
    }
    if (spec.fail_on.includes(result.status)) {
      return result.status === "unknown" ? 4 : 3;
    }
    if (policy.fail_closed && spec.required && (result.status === "fail" || result.status === "unknown")) {
      return result.status === "unknown" ? 4 : 3;
    }
  }
  return 0;
}
