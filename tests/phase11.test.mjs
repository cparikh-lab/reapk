import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateEvidence } from "../packages/contract/dist/index.js";
import { parseDexHeader, DexError } from "../packages/cli/dist/cli/src/parsers/dex.js";
import { parseElf } from "../packages/cli/dist/cli/src/parsers/elf.js";
import { BufferSource } from "../packages/cli/dist/cli/src/io.js";
import { checkDexBudget } from "../packages/cli/dist/cli/src/gates.js";
import { writeDefaultApk, writeTempApk } from "./helpers/apk.mjs";
import { buildElf } from "./helpers/elf.mjs";
import { buildDex } from "./helpers/dex.mjs";
import { buildManifest } from "./helpers/axml.mjs";

const CLI = "packages/cli/dist/cli/src/main.js";

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function metric(evidence, name, subjectId) {
  return evidence.observations.find((o) => o.metric === name && (!subjectId || o.subject.id === subjectId));
}

function inspectJson(apk, extra = []) {
  const result = run(["inspect", apk, ...extra]);
  assert.equal(result.status, 0, result.stderr);
  const evidence = JSON.parse(result.stdout);
  const valid = validateEvidence(evidence);
  assert.equal(valid.ok, true, JSON.stringify(valid.issues));
  return evidence;
}

function writeEvidence(evidence) {
  const dir = mkdtempSync(join(tmpdir(), "reapk-p11-"));
  const path = join(dir, "evidence.json");
  writeFileSync(path, JSON.stringify(evidence));
  return path;
}

test("DEX method_ids boundary 65535 and 65536 parse, 65537 is rejected", () => {
  for (const count of [65535, 65536]) {
    const header = parseDexHeader(new BufferSource(buildDex({ method_ids: count })));
    assert.equal(header.method_ids, count);
    assert.equal(header.method_ids_headroom, 65536 - count);
  }
  assert.throws(() => parseDexHeader(new BufferSource(buildDex({ method_ids: 65537 }))), DexError);

  const ok65535 = inspectJson(writeDefaultApk({ dexCounts: { method_ids: 65535 } }));
  const ok65536 = inspectJson(writeDefaultApk({ dexCounts: { method_ids: 65536 } }));
  assert.equal(metric(ok65535, "dex.file.method_ids", "classes.dex").value, 65535);
  assert.equal(metric(ok65536, "dex.file.method_ids", "classes.dex").value, 65536);
  assert.equal(ok65536.coverage.dex.status, "complete");

  const bad = inspectJson(writeDefaultApk({ dexCounts: { method_ids: 65537 } }));
  assert.equal(bad.coverage.dex.status, "partial");
  assert.ok(bad.limitations.some((l) => l.code === "DEX_PARSE_FAILED"));
});

test("DEX type_ids, proto_ids, and field_ids accept 65536 and reject 65537", () => {
  for (const field of ["type_ids", "proto_ids", "field_ids"]) {
    const ok = parseDexHeader(new BufferSource(buildDex({ [field]: 65536 })));
    assert.equal(ok[field], 65536);
    assert.throws(() => parseDexHeader(new BufferSource(buildDex({ [field]: 65537 }))), DexError);
  }
});

test("DEX string_ids_size 90000 parses as a uint32 count", () => {
  const header = parseDexHeader(new BufferSource(buildDex({ string_ids: 90000 })));
  assert.equal(header.string_ids, 90000);
  assert.equal(header.string_ids_headroom, null);
  const evidence = inspectJson(writeDefaultApk({ dexCounts: { string_ids: 90000 } }));
  assert.equal(metric(evidence, "dex.file.string_ids", "classes.dex").value, 90000);
  assert.equal(evidence.coverage.dex.status, "complete");
  const gated = run(["gate", writeEvidence(evidence), "--policy", "policies/release-16kb.json"]);
  assert.equal(JSON.parse(gated.stdout).checks.find((c) => c.id === "dex_budget_headroom").status, "pass");
  assert.equal(gated.status, 0, gated.stderr);
});

test("partial DEX parse coverage cannot produce a dex_budget_headroom pass", () => {
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true }), method: "stored" },
    { name: "classes.dex", data: buildDex({ method_ids: 12 }), method: "stored" },
    { name: "classes2.dex", data: Buffer.from("not-a-dex-header"), method: "stored" },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(evidence.coverage.dex.status, "partial");
  const check = checkDexBudget(evidence);
  assert.notEqual(check.status, "pass");
  assert.equal(check.status, "unknown");
  const gated = run(["gate", writeEvidence(evidence), "--policy", "policies/release-16kb.json"]);
  const report = JSON.parse(gated.stdout);
  assert.notEqual(report.checks.find((c) => c.id === "dex_budget_headroom").status, "pass");
  assert.equal(gated.status, 4);
});

test("large ELF export table does not overflow the call stack", () => {
  const exports = [];
  for (let i = 0; i < 150000; i++) {
    exports.push(`Java_com_example_N${i}`);
  }
  const elf = buildElf({ omitSymtab: true, jniOnLoad: true, exports });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.equal(parsed.dynsym_count, 150002);
  assert.equal(parsed.java_exports_defined.length, 150000);
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true }), method: "deflated" },
    { name: "classes.dex", data: buildDex(), method: "deflated" },
    { name: "lib/arm64-v8a/libhuge.so", data: elf, method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "elf.library.java_exports_defined_count", "lib/arm64-v8a/libhuge.so").value, 150000);
  assert.equal(metric(evidence, "elf.library.dynsym_count", "lib/arm64-v8a/libhuge.so").value, 150002);
});

test("sectionless ELF32 and ELF64 are never classified as stripped_clean", () => {
  for (const cls of [32, 64]) {
    const elf = buildElf({
      class: cls,
      machine: cls === 32 ? 40 : 183,
      sectionless: true,
      omitSymtab: true,
      jniOnLoad: true,
      exports: ["Java_com_example_Native_ping"],
    });
    const parsed = parseElf(new BufferSource(elf), cls === 32 ? "armeabi-v7a" : "arm64-v8a");
    assert.equal(parsed.section_headers_present, false);
    assert.equal(parsed.symtab_hygiene, "unknown");
    assert.notEqual(parsed.symtab_hygiene, "stripped_clean");
    assert.equal(parsed.dynsym_count_known, true);
    assert.ok(parsed.dynsym_count >= 2);
    const abiDir = cls === 32 ? "armeabi-v7a" : "arm64-v8a";
    const libName = `lib/${abiDir}/libsec.so`;
    const apk = writeTempApk([
      { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true }), method: "deflated" },
      { name: "classes.dex", data: buildDex(), method: "deflated" },
      { name: libName, data: elf, method: "stored" },
    ], { alignStored: true });
    const evidence = inspectJson(apk);
    assert.equal(metric(evidence, "elf.library.symtab_hygiene", libName).value, "unknown");
    assert.ok(evidence.limitations.some((l) => l.code === "ELF_SECTION_HEADERS_ABSENT"));
    const gated = run(["gate", writeEvidence(evidence), "--policy", "policies/release-16kb.json"]);
    assert.equal(JSON.parse(gated.stdout).checks.find((c) => c.id === "native_hygiene").status, "unknown");
    assert.equal(gated.status, 4);
  }
});

test("sectionless ELF dynsym count comes from DT_HASH rather than a 16 MiB fallback", () => {
  const elf = buildElf({
    class: 64,
    sectionless: true,
    jniOnLoad: true,
    exports: ["Java_com_example_Native_ping"],
  });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.equal(parsed.dynsym_count, 3);
  assert.notEqual(parsed.dynsym_count, 1048576);
});

test("Superpack assets/lib/libs.spo and Valdi valdimodule are detected", () => {
  const spo = writeDefaultApk({
    extra: [{ name: "assets/lib/libs.spo", data: Buffer.from("spo-fixture"), method: "stored" }],
  });
  const spoEv = inspectJson(spo);
  assert.ok(metric(spoEv, "container.detected_ids").value.includes("superpack"));
  assert.equal(metric(spoEv, "container.packed_native_uninspected").value, true);
  const spoGate = run(["gate", writeEvidence(spoEv), "--policy", "policies/release-16kb.json"]);
  const spoReport = JSON.parse(spoGate.stdout);
  assert.notEqual(spoReport.checks.find((c) => c.id === "sixteen_kb_readiness").status, "pass");
  assert.equal(spoReport.checks.find((c) => c.id === "sixteen_kb_readiness").status, "unknown");
  assert.equal(spoGate.status, 4);

  const valdi = writeDefaultApk({
    extra: [{ name: "assets/sample.valdimodule", data: Buffer.from("valdi-fixture"), method: "stored" }],
  });
  const valdiEv = inspectJson(valdi);
  assert.ok(metric(valdiEv, "container.detected_ids").value.includes("valdi"));
  assert.equal(metric(valdiEv, "container.native_coverage_complete").value, false);
});

test("config split without extractNativeLibs reports not_declared_in_split and inherits with --base", () => {
  const base = writeDefaultApk({ extractNativeLibs: false, libMethod: "stored" }, { alignStored: true });
  const split = writeTempApk([
    {
      name: "AndroidManifest.xml",
      data: buildManifest({ extractNativeLibs: null, split: "config.arm64_v8a" }),
      method: "deflated",
    },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true, filename: "split_config.arm64_v8a.apk" });

  const standalone = inspectJson(split);
  assert.equal(metric(standalone, "manifest.is_split_apk").value, true);
  assert.equal(metric(standalone, "manifest.split_name").value, "config.arm64_v8a");
  assert.equal(metric(standalone, "manifest.extract_native_libs").value, null);
  assert.equal(metric(standalone, "manifest.extract_native_libs_origin").value, "not_declared_in_split");
  assert.ok(standalone.limitations.some((l) => l.code === "MANIFEST_EXTRACT_NATIVE_LIBS_NOT_DECLARED_IN_SPLIT"));
  const standaloneGate = run(["gate", split, "--policy", "policies/release-16kb.json"]);
  assert.equal(JSON.parse(standaloneGate.stdout).checks.find((c) => c.id === "sixteen_kb_readiness").status, "unknown");
  assert.equal(standaloneGate.status, 4);

  const inherited = inspectJson(split, ["--base", base]);
  assert.equal(metric(inherited, "manifest.extract_native_libs").value, false);
  assert.equal(metric(inherited, "manifest.extract_native_libs_origin").value, "inherited_from_base");
  const inheritedGate = run(["gate", split, "--policy", "policies/release-16kb.json", "--base", base]);
  const inheritedReport = JSON.parse(inheritedGate.stdout);
  assert.equal(inheritedReport.checks.find((c) => c.id === "sixteen_kb_readiness").status, "pass");
  assert.equal(inheritedGate.status, 0, inheritedGate.stderr + inheritedGate.stdout);
});
