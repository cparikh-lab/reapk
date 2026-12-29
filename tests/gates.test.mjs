import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeDefaultApk } from "./helpers/apk.mjs";

const CLI = "packages/cli/dist/cli/src/main.js";

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function writeEvidence(apk) {
  const inspected = run(["inspect", apk]);
  assert.equal(inspected.status, 0, inspected.stderr);
  const dir = mkdtempSync(join(tmpdir(), "reapk-ev-"));
  const path = join(dir, "evidence.json");
  writeFileSync(path, inspected.stdout);
  return path;
}

test("validate accepts Evidence v2 and rejects truncated JSON", () => {
  const evidence = writeEvidence(writeDefaultApk());
  const ok = run(["validate", evidence]);
  assert.equal(ok.status, 0, ok.stderr);
  const dir = mkdtempSync(join(tmpdir(), "reapk-bad-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, "{");
  assert.equal(run(["validate", bad]).status, 1);
});

test("release-16kb passes an aligned extractNativeLibs false fixture", () => {
  const evidence = writeEvidence(writeDefaultApk({ extractNativeLibs: false, libMethod: "stored" }, { alignStored: true }));
  const result = run(["gate", evidence, "--policy", "policies/release-16kb.json"]);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  const report = JSON.parse(result.stdout);
  assert.equal(report.schema, "reapk.gate-report/1.0");
  assert.equal(report.checks.find((c) => c.id === "sixteen_kb_readiness").status, "pass");
});

test("release-16kb fails closed on misaligned stored libraries", () => {
  const evidence = writeEvidence(writeDefaultApk({ extractNativeLibs: false, libMethod: "stored" }, { alignStored: false }));
  const result = run(["gate", evidence, "--policy", "policies/release-16kb.json"]);
  assert.equal(result.status, 3, result.stdout);
  const report = JSON.parse(result.stdout);
  assert.equal(report.checks.find((c) => c.id === "sixteen_kb_readiness").status, "fail");
});

test("DEX warn at 60000 and keep legal 65535 and 65536 counts passing", () => {
  const warnPath = writeEvidence(writeDefaultApk({ dexCounts: { method_ids: 60000 } }));
  const legalPath = writeEvidence(writeDefaultApk({ dexCounts: { method_ids: 65535 } }));
  const ceilPath = writeEvidence(writeDefaultApk({ dexCounts: { method_ids: 65536 } }));
  const warn = run(["gate", warnPath, "--policy", "policies/release-16kb.json"]);
  const legal = run(["gate", legalPath, "--policy", "policies/release-16kb.json"]);
  const ceil = run(["gate", ceilPath, "--policy", "policies/release-16kb.json"]);
  assert.equal(JSON.parse(warn.stdout).checks.find((c) => c.id === "dex_budget_headroom").status, "warn");
  assert.equal(warn.status, 0, warn.stderr);
  assert.equal(JSON.parse(legal.stdout).checks.find((c) => c.id === "dex_budget_headroom").status, "warn");
  assert.equal(legal.status, 0, legal.stderr);
  assert.equal(JSON.parse(ceil.stdout).checks.find((c) => c.id === "dex_budget_headroom").status, "warn");
  assert.equal(ceil.status, 0, ceil.stderr);
});

test("atlas-publication allows packaging warnings", () => {
  const evidence = writeEvidence(writeDefaultApk({ dexCounts: { method_ids: 60000 } }));
  const result = run(["gate", evidence, "--policy", "policies/atlas-publication.json"]);
  assert.equal(result.status, 0, result.stderr + result.stdout);
  const report = JSON.parse(result.stdout);
  assert.equal(report.checks.find((c) => c.id === "schema_valid").status, "pass");
  assert.equal(report.checks.find((c) => c.id === "dex_budget_headroom").status, "warn");
});

test("missing extractNativeLibs is an unresolved required check", () => {
  const evidence = writeEvidence(writeDefaultApk({ extractNativeLibs: null }));
  const result = run(["gate", evidence, "--policy", "policies/release-16kb.json"]);
  assert.equal(JSON.parse(result.stdout).checks.find((c) => c.id === "sixteen_kb_readiness").status, "unknown");
  assert.equal(result.status, 4);
});

test("diff and atlas build/verify round trip", () => {
  const a = writeEvidence(writeDefaultApk({ versionName: "1.0.0" }));
  const b = writeEvidence(writeDefaultApk({ versionName: "1.0.1" }));
  const diff = run(["diff", a, b]);
  assert.equal(diff.status, 0, diff.stderr);
  const body = JSON.parse(diff.stdout);
  assert.ok(body.changed.some((c) => c.metric === "manifest.version_name"));

  const dir = mkdtempSync(join(tmpdir(), "reapk-atlas-"));
  const snapshot = join(dir, "snapshot.json");
  const built = run(["atlas", "build", "--output", snapshot, a, b]);
  assert.equal(built.status, 0, built.stderr);
  const verified = run(["atlas", "verify", snapshot]);
  assert.equal(verified.status, 0, verified.stderr);
});

test("usage errors exit 2", () => {
  assert.equal(run([]).status, 2);
  assert.equal(run(["query", "missing.apk"]).status, 2);
});
