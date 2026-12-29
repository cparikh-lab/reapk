import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateEvidence } from "../packages/contract/dist/index.js";
import { writeDefaultApk, writeTempApk, defaultEntries } from "./helpers/apk.mjs";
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

test("inspect emits valid Evidence v2 for a synthetic aligned APK", () => {
  const apk = writeDefaultApk({ extractNativeLibs: false, libMethod: "stored" }, { alignStored: true });
  const result = run(["inspect", apk]);
  assert.equal(result.status, 0, result.stderr);
  const evidence = JSON.parse(result.stdout);
  const valid = validateEvidence(evidence);
  assert.equal(valid.ok, true, JSON.stringify(valid.issues));
  assert.equal(evidence.schema, "reapk.evidence/2.0");
  assert.equal(metric(evidence, "manifest.package").value, "com.example.reapk");
  assert.equal(metric(evidence, "manifest.extract_native_libs").value, false);
  assert.equal(metric(evidence, "zip.entry.stored_aligned_16kb", "lib/arm64-v8a/libdemo.so").value, true);
  assert.equal(metric(evidence, "elf.library.pt_load_16kb", "lib/arm64-v8a/libdemo.so").value, true);
  assert.equal(metric(evidence, "elf.library.symtab_hygiene", "lib/arm64-v8a/libdemo.so").value, "stripped_clean");
  assert.equal(metric(evidence, "elf.library.java_exports_defined_count", "lib/arm64-v8a/libdemo.so").value, 1);
  assert.equal(metric(evidence, "elf.library.jni_onload", "lib/arm64-v8a/libdemo.so").value, true);
});

test("stored misaligned native library is reported", () => {
  const apk = writeDefaultApk({ extractNativeLibs: false, libMethod: "stored" }, { alignStored: false });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "zip.entry.stored_aligned_16kb", "lib/arm64-v8a/libdemo.so").value, false);
});

test("deflated native library is recorded", () => {
  const apk = writeDefaultApk({ extractNativeLibs: true, libMethod: "deflated" }, { alignStored: false });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "zip.native.deflated_count").value, 1);
  assert.equal(metric(evidence, "zip.entry.method", "lib/arm64-v8a/libdemo.so").value, "deflated");
});

test("ELF32 and ELF64 PT_LOAD pass and fail are distinguished", () => {
  const pass64 = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true }), method: "stored" },
    { name: "classes.dex", data: buildDex(), method: "stored" },
    { name: "lib/arm64-v8a/libok.so", data: buildElf({ class: 64, pAlign: 16384, omitSymtab: true }), method: "stored" },
    { name: "lib/armeabi-v7a/libok.so", data: buildElf({ class: 32, machine: 40, pAlign: 16384, omitSymtab: true }), method: "stored" },
  ]);
  const fail64 = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true }), method: "stored" },
    { name: "classes.dex", data: buildDex(), method: "stored" },
    { name: "lib/arm64-v8a/libbad.so", data: buildElf({ class: 64, pAlign: 4096, omitSymtab: true }), method: "stored" },
    { name: "lib/armeabi-v7a/libbad.so", data: buildElf({ class: 32, machine: 40, pAlign: 4096, omitSymtab: true }), method: "stored" },
  ]);
  const passEv = JSON.parse(run(["inspect", pass64]).stdout);
  const failEv = JSON.parse(run(["inspect", fail64]).stdout);
  assert.equal(metric(passEv, "elf.library.pt_load_16kb", "lib/arm64-v8a/libok.so").value, true);
  assert.equal(metric(passEv, "elf.library.class", "lib/armeabi-v7a/libok.so").value, 32);
  assert.equal(metric(failEv, "elf.library.pt_load_16kb", "lib/arm64-v8a/libbad.so").value, false);
  assert.equal(metric(failEv, "elf.library.pt_load_16kb", "lib/armeabi-v7a/libbad.so").value, false);
});

test("DEX counts near 65532 and 65535 are measured with headroom", () => {
  const warnApk = writeDefaultApk({ dexCounts: { method_ids: 65532 } });
  const ceilApk = writeDefaultApk({ dexCounts: { field_ids: 65535 } });
  const warnEv = JSON.parse(run(["inspect", warnApk]).stdout);
  const ceilEv = JSON.parse(run(["inspect", ceilApk]).stdout);
  assert.equal(metric(warnEv, "dex.file.method_ids", "classes.dex").value, 65532);
  assert.equal(metric(warnEv, "dex.file.method_ids_headroom", "classes.dex").value, 3);
  assert.equal(metric(ceilEv, "dex.file.field_ids", "classes.dex").value, 65535);
  assert.equal(metric(ceilEv, "dex.file.field_ids_headroom", "classes.dex").value, 0);
});

test("asset DEX is kept distinct from root DEX", () => {
  const apk = writeDefaultApk({ assetDex: true });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "dex.root.count").value, 1);
  assert.equal(metric(evidence, "dex.asset.count").value, 1);
  assert.equal(metric(evidence, "dex.file.role", "assets/webapk.dex").value, "asset");
});

test("symtab hygiene distinguishes stripped, residual, and retained", () => {
  const stripped = writeDefaultApk({ omitSymtab: true });
  const residual = writeDefaultApk({ omitSymtab: false, symtabCount: 5 });
  const retained = writeDefaultApk({ omitSymtab: false, symtabCount: 32 });
  assert.equal(metric(JSON.parse(run(["inspect", stripped]).stdout), "elf.library.symtab_hygiene", "lib/arm64-v8a/libdemo.so").value, "stripped_clean");
  assert.equal(metric(JSON.parse(run(["inspect", residual]).stdout), "elf.library.symtab_hygiene", "lib/arm64-v8a/libdemo.so").value, "residual_stub");
  assert.equal(metric(JSON.parse(run(["inspect", retained]).stdout), "elf.library.symtab_hygiene", "lib/arm64-v8a/libdemo.so").value, "retained_symtab");
});

test("defined Java exports are counted and undefined Java symbols are separate", () => {
  const apk = writeDefaultApk({
    exports: ["Java_com_example_Native_ping"],
    undefinedJava: ["Java_com_example_Native_missing"],
  });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "elf.library.java_exports_defined_count", "lib/arm64-v8a/libdemo.so").value, 1);
  assert.equal(metric(evidence, "elf.library.java_exports_undefined_count", "lib/arm64-v8a/libdemo.so").value, 1);
});

test("JNI density is unknown when .text is absent", () => {
  const apk = writeDefaultApk({ withText: false });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "elf.library.jni_density_per_mib_text", "lib/arm64-v8a/libdemo.so").value, "unknown");
  assert.ok(evidence.limitations.some((l) => l.code === "ELF_TEXT_ABSENT"));
});

test("Superpack container marker is inferred and coverage is incomplete", () => {
  const apk = writeDefaultApk({
    extra: [{ name: "lib/arm64-v8a/libsuperpack.so", data: buildElf({ omitSymtab: true, exports: ["_superpack_archive_start"] }), method: "stored" }],
  });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.ok(metric(evidence, "container.detected_ids").value.includes("superpack"));
  assert.equal(metric(evidence, "container.native_coverage_complete").value, false);
  assert.ok(evidence.limitations.some((l) => l.code === "CONTAINER_UNINSPECTED"));
});

test("Android TV manifest flags are extracted", () => {
  const apk = writeDefaultApk({ leanback: true, liveTv: true, leanbackLauncher: true });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "manifest.leanback").value, true);
  assert.equal(metric(evidence, "manifest.live_tv").value, true);
  assert.equal(metric(evidence, "manifest.leanback_launcher").value, true);
});

test("duplicate ZIP entries are reported", () => {
  const entries = defaultEntries();
  entries.push({ name: "classes.dex", data: buildDex({ method_ids: 9 }), method: "deflated" });
  const apk = writeTempApk(entries, { alignStored: true });
  const evidence = JSON.parse(run(["inspect", apk]).stdout);
  assert.equal(metric(evidence, "zip.duplicate_name_count").value, 1);
  assert.ok(evidence.limitations.some((l) => l.code === "ZIP_DUPLICATE_ENTRIES"));
});

test("truncated files are invalid input", () => {
  const dir = mkdtempSync(join(tmpdir(), "reapk-trunc-"));
  const path = join(dir, "trunc.apk");
  writeFileSync(path, Buffer.from("PK"));
  const result = run(["inspect", path]);
  assert.equal(result.status, 1);
});

test("query filters by layer and metric and keeps limitations", () => {
  const apk = writeDefaultApk();
  const result = run(["query", apk, "--layer", "dex", "--metric", "dex.file.method_ids"]);
  assert.equal(result.status, 0, result.stderr);
  const body = JSON.parse(result.stdout);
  assert.ok(body.observations.every((o) => o.metric === "dex.file.method_ids"));
  assert.ok(Array.isArray(body.limitations));
});
