import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  ATLAS_SCHEMA,
  hashCanonical,
  validateAtlasSnapshot,
  validateEvidence,
  type AtlasRecord,
  type AtlasSnapshot,
  type EvidenceV2,
} from "../../contract/src/index.js";

export function buildAtlas(paths: string[]): AtlasSnapshot {
  const records: AtlasRecord[] = [];
  for (const path of paths) {
    const raw = JSON.parse(readFileSync(path, "utf8")) as unknown;
    const valid = validateEvidence(raw);
    if (!valid.ok) {
      throw new Error(`invalid evidence ${path}: ${valid.issues.map((i) => i.message).join("; ")}`);
    }
    const evidence = raw as EvidenceV2;
    const rec: AtlasRecord = {
      path,
      evidence_sha256: hashCanonical(evidence),
      apk_sha256: evidence.provenance.apk_sha256,
      apk_byte_length: evidence.provenance.apk_byte_length,
      package: evidence.target.package ?? null,
      version_name: evidence.target.version_name ?? null,
    };
    records.push(rec);
  }
  records.sort((a, b) => a.evidence_sha256.localeCompare(b.evidence_sha256) || a.path.localeCompare(b.path));
  return { schema: ATLAS_SCHEMA, records };
}

export interface AtlasVerifyResult {
  ok: boolean;
  checked: number;
  failures: string[];
}

export function verifyAtlas(snapshotPath: string): AtlasVerifyResult {
  const snapshotRaw = JSON.parse(readFileSync(snapshotPath, "utf8")) as unknown;
  const valid = validateAtlasSnapshot(snapshotRaw);
  if (!valid.ok) {
    return { ok: false, checked: 0, failures: valid.issues.map((i) => `${i.path}: ${i.message}`) };
  }
  const snapshot = snapshotRaw as AtlasSnapshot;
  const failures: string[] = [];
  for (const record of snapshot.records) {
    const evidencePath = resolve(record.path);
    let raw: unknown;
    try {
      raw = JSON.parse(readFileSync(evidencePath, "utf8")) as unknown;
    } catch (err) {
      failures.push(`${record.path}: unable to read evidence (${err instanceof Error ? err.message : "error"})`);
      continue;
    }
    const evValid = validateEvidence(raw);
    if (!evValid.ok) {
      failures.push(`${record.path}: evidence failed schema validation`);
      continue;
    }
    const evidence = raw as EvidenceV2;
    const digest = hashCanonical(evidence);
    if (digest !== record.evidence_sha256) {
      failures.push(`${record.path}: evidence SHA-256 mismatch`);
    }
    if (evidence.provenance.apk_sha256 !== record.apk_sha256) {
      failures.push(`${record.path}: APK SHA-256 mismatch`);
    }
    if (evidence.provenance.apk_byte_length !== record.apk_byte_length) {
      failures.push(`${record.path}: APK byte length mismatch`);
    }
  }
  return { ok: failures.length === 0, checked: snapshot.records.length, failures };
}
