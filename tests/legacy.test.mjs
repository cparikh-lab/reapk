import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { inspectLegacyBenchmarks, isLegacyBenchmarks, validateEvidence } from "../packages/contract/dist/index.js";

test("legacy baseline inspector reads four APKs and free-text evidence_v2", () => {
  const doc = JSON.parse(readFileSync("fixtures/baselines/rea_apk_benchmarks.json", "utf8"));
  assert.equal(isLegacyBenchmarks(doc), true);
  const inspection = inspectLegacyBenchmarks(doc);
  assert.equal(inspection.compatible_with_reapk_evidence_2_0, false);
  assert.equal(inspection.apk_count, 4);
  const keys = inspection.apks.map((a) => a.key).sort();
  assert.deepEqual(keys, ["brave", "signal", "telegram", "whatsapp"]);
  assert.ok(inspection.evidence_record_count >= 4);
  assert.equal(inspection.evidence.telegram[0].observations_are_strings, true);
  assert.equal(validateEvidence(doc).ok, false);
});

test("ablation baseline records the 865x reduction context", () => {
  const doc = JSON.parse(readFileSync("fixtures/baselines/rea_ab_ablation.json", "utf8"));
  assert.equal(doc.totals.ratios.raw_vs_full_apk_evidence, 865.44);
});
