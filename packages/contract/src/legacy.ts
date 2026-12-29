/**
 * Read-only inspector for the historical Python evidence_v2 baseline format.
 * This adapter never upgrades legacy records into reapk.evidence/2.0.
 */

export interface LegacyApkSummary {
  key: string;
  filename: string | null;
  sha256: string | null;
  byte_length: number | null;
  zip_entry_count: number | null;
  package_name: string | null;
  version_name: string | null;
}

export interface LegacyEvidenceRecord {
  id: string | null;
  target: string | null;
  provider: string | null;
  digest: string | null;
  confidence: string | null;
  observation_count: number;
  limitation_count: number;
  observations_are_strings: boolean;
  limitations_are_strings: boolean;
}

export interface LegacyInspection {
  format: "legacy-python-evidence_v2";
  compatible_with_reapk_evidence_2_0: false;
  lab: string | null;
  generated_at: string | null;
  apk_count: number;
  apks: LegacyApkSummary[];
  evidence_record_count: number;
  evidence: Record<string, LegacyEvidenceRecord[]>;
  notes: string[];
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" ? value : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

export function inspectLegacyBenchmarks(doc: unknown): LegacyInspection {
  if (!isObject(doc)) {
    throw new Error("legacy baseline must be a JSON object");
  }
  const notes: string[] = [
    "Legacy evidence_v2 records store observations and limitations as free-text strings.",
    "reapk.evidence/2.0 requires typed observations with metric, subject, value, unit, and basis.",
    "This helper is read-only and does not rewrite the baseline into Evidence v2.",
  ];

  const apks: LegacyApkSummary[] = [];
  if (isObject(doc.apks)) {
    for (const [key, raw] of Object.entries(doc.apks)) {
      if (!isObject(raw)) {
        continue;
      }
      const manifest = isObject(raw.manifest) ? raw.manifest : {};
      apks.push({
        key,
        filename: asString(raw.filename),
        sha256: asString(raw.sha256),
        byte_length: asNumber(raw.apk_size_bytes),
        zip_entry_count: asNumber(raw.zip_entry_count),
        package_name: asString(manifest.package),
        version_name: asString(manifest.versionName),
      });
    }
  }

  const evidence: Record<string, LegacyEvidenceRecord[]> = {};
  let evidenceRecordCount = 0;
  if (isObject(doc.evidence_v2)) {
    for (const [key, raw] of Object.entries(doc.evidence_v2)) {
      if (!Array.isArray(raw)) {
        continue;
      }
      evidence[key] = raw.map((item) => {
        evidenceRecordCount += 1;
        const rec = isObject(item) ? item : {};
        const observations = Array.isArray(rec.observations) ? rec.observations : [];
        const limitations = Array.isArray(rec.limitations) ? rec.limitations : [];
        return {
          id: asString(rec.id),
          target: asString(rec.target),
          provider: asString(rec.provider),
          digest: asString(rec.digest),
          confidence: asString(rec.confidence),
          observation_count: observations.length,
          limitation_count: limitations.length,
          observations_are_strings: observations.every((o) => typeof o === "string"),
          limitations_are_strings: limitations.every((o) => typeof o === "string"),
        };
      });
    }
  }

  return {
    format: "legacy-python-evidence_v2",
    compatible_with_reapk_evidence_2_0: false,
    lab: asString(doc.lab),
    generated_at: asString(doc.generated_at),
    apk_count: apks.length,
    apks,
    evidence_record_count: evidenceRecordCount,
    evidence,
    notes,
  };
}

export function isLegacyBenchmarks(doc: unknown): boolean {
  return isObject(doc) && isObject(doc.apks) && isObject(doc.evidence_v2);
}

export function isEvidenceV2(doc: unknown): boolean {
  return isObject(doc) && doc.schema === "reapk.evidence/2.0";
}
