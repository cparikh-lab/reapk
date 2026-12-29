import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { gzipSync } from "node:zlib";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { validateEvidence } from "../packages/contract/dist/index.js";
import { parseDexStructure, scanDexCompilerMarkers, redexMarkerIn } from "../packages/cli/dist/cli/src/parsers/dex.js";
import { parseElf } from "../packages/cli/dist/cli/src/parsers/elf.js";
import { shannonEntropyBuffer } from "../packages/cli/dist/cli/src/entropy.js";
import { BufferSource } from "../packages/cli/dist/cli/src/io.js";
import { writeTempApk } from "./helpers/apk.mjs";
import { buildManifest } from "./helpers/axml.mjs";
import { buildFullDex } from "./helpers/dex.mjs";
import { buildElf } from "./helpers/elf.mjs";

const CLI = "packages/cli/dist/cli/src/main.js";

function run(args) {
  return spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
}

function metric(evidence, name, subjectId) {
  return evidence.observations.find((o) => o.metric === name && (!subjectId || o.subject.id === subjectId));
}

function inspectJson(apk) {
  const result = run(["inspect", apk]);
  assert.equal(result.status, 0, result.stderr);
  const evidence = JSON.parse(result.stdout);
  const valid = validateEvidence(evidence);
  assert.equal(valid.ok, true, JSON.stringify(valid.issues));
  return evidence;
}

function highEntropyBytes(n, seed = 0x12345678) {
  const buf = Buffer.alloc(n);
  let x = seed >>> 0;
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    buf[i] = x & 0xff;
  }
  return buf;
}

function writeEvidence(evidence) {
  const dir = mkdtempSync(join(tmpdir(), "reapk-obf-"));
  const path = join(dir, "evidence.json");
  writeFileSync(path, JSON.stringify(evidence));
  return path;
}

test("full DEX parser reads class descriptors and R8 marker metadata", () => {
  const dex = buildFullDex({
    classNames: ["com.example.MainActivity", "a.b"],
    extraStrings: ['~~R8{"compilation-mode":"release","min-api":24,"version":"8.5.10"}'],
  });
  const structure = parseDexStructure(new BufferSource(dex));
  assert.ok(structure.class_descriptors.includes("Lcom/example/MainActivity;"));
  assert.ok(structure.class_descriptors.includes("La/b;"));
  const markers = scanDexCompilerMarkers(structure.strings);
  const r8 = markers.find((m) => m.kind === "r8");
  assert.ok(r8);
  assert.equal(r8.version, "8.5.10");
  assert.equal(r8.min_api, "24");
});

test("normal low-entropy ELF is not flagged as encrypted or RWX", () => {
  const elf = buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.equal(parsed.has_rwx_load_segment, false);
  assert.equal(parsed.suspected_encrypted_or_packed, false);
  assert.ok(parsed.text_entropy !== null && parsed.text_entropy < 1);
  assert.ok(parsed.exec_entropy !== null && parsed.exec_entropy < 7.4);
  assert.deepEqual(parsed.packer_markers, []);
});

test("high-entropy RWX ELF is flagged with exact entropy and packer fields", () => {
  const elf = buildElf({
    omitSymtab: true,
    jniOnLoad: true,
    exports: [],
    highEntropyText: true,
    textSize: 8192,
    rwx: true,
    upxMarker: true,
  });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.equal(parsed.has_rwx_load_segment, true);
  assert.equal(parsed.suspected_encrypted_or_packed, true);
  assert.ok(parsed.text_entropy !== null && parsed.text_entropy >= 7.4);
  assert.ok(parsed.packer_markers.includes("UPX!"));
  const entropy = shannonEntropyBuffer(highEntropyBytes(8192));
  assert.ok(entropy >= 7.4);
});

test("unobfuscated D8 APK classifies as none_or_d8", () => {
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", "com.example.MainActivity", "com.example.util.Helper"],
        extraStrings: ['~~D8{"min-api":24,"version":"8.5.10"}'],
      }),
      method: "deflated",
    },
    { name: "res/layout/activity_main.xml", data: Buffer.from("<xml/>"), method: "deflated" },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "obfuscation.classification").value, "none_or_d8");
  assert.equal(metric(evidence, "obfuscation.class.parsed").value, true);
  assert.ok(metric(evidence, "obfuscation.class.ratio").value < 0.35);
  assert.ok(metric(evidence, "obfuscation.compiler_markers").value.some((m) => String(m).includes("~~D8")));
  assert.equal(metric(evidence, "elf.library.has_rwx_load_segment", "lib/arm64-v8a/libdemo.so").value, false);
  assert.equal(metric(evidence, "elf.library.suspected_encrypted_or_packed", "lib/arm64-v8a/libdemo.so").value, false);
});

test("standard R8 APK classifies as r8_proguard_standard", () => {
  const shortClasses = [];
  for (const pkg of ["a", "b", "c"]) {
    for (const cls of ["a", "b", "c", "d"]) {
      shortClasses.push(`${pkg}.${cls}`);
    }
  }
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", ...shortClasses],
        extraStrings: ['~~R8{"compilation-mode":"release","min-api":24,"version":"8.5.10"}'],
      }),
      method: "deflated",
    },
    { name: "res/a.xml", data: Buffer.from("<xml/>"), method: "deflated" },
    { name: "res/b.xml", data: Buffer.from("<xml/>"), method: "deflated" },
    { name: "res/c.xml", data: Buffer.from("<xml/>"), method: "deflated" },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "obfuscation.classification").value, "r8_proguard_standard");
  assert.ok(metric(evidence, "obfuscation.compiler_markers").value.some((m) => String(m).includes("~~R8")));
  assert.ok(metric(evidence, "obfuscation.class.ratio").value >= 0.35);
  assert.ok(metric(evidence, "obfuscation.res.shortened_ratio").value >= 0.5);
  const tools = metric(evidence, "obfuscation.detected_tools").value;
  assert.ok(tools.some((t) => t.id === "r8" && t.confidence === "high" && t.evidence.length > 0));
});

test("hardened APK without vendor markers stays unattributed", () => {
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", "com.example.MainActivity"],
        extraStrings: ["dynamic loading"],
      }),
      method: "deflated",
    },
    {
      name: "lib/arm64-v8a/libsec.so",
      data: buildElf({ sectionless: true, omitSymtab: true, jniOnLoad: true, exports: [] }),
      method: "stored",
    },
    {
      name: "lib/arm64-v8a/liba1b2.so",
      data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: [] }),
      method: "stored",
    },
    {
      name: "lib/arm64-v8a/libroot-detection.so",
      data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }),
      method: "stored",
    },
    { name: "assets/payload.bin", data: highEntropyBytes(4096), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "obfuscation.classification").value, "hardened_or_commercial_obfuscator");
  assert.ok(metric(evidence, "obfuscation.native.sectionless_elf_count").value >= 1);
  assert.ok(metric(evidence, "obfuscation.native.short_hex_libs").value.includes("lib/arm64-v8a/liba1b2.so"));
  assert.ok(metric(evidence, "obfuscation.native.rasp_signals").value.includes("root-detection"));
  assert.ok(metric(evidence, "obfuscation.assets.high_entropy").value.includes("assets/payload.bin"));
  const tools = metric(evidence, "obfuscation.detected_tools").value;
  assert.equal(tools.some((t) => t.id === "dexguard"), false);
  assert.ok(evidence.limitations.some((l) => l.code === "OBFUSCATION_VENDOR_UNATTRIBUTED"));
  assert.ok(evidence.limitations.some((l) => l.code === "OBFUSCATION_STATIC_ONLY"));
});

test("DexGuard marker yields high-confidence vendor attribution", () => {
  const apk = writeTempApk([
    {
      name: "AndroidManifest.xml",
      data: buildManifest({ extractNativeLibs: true, applicationName: "com.stub.StubApp" }),
      method: "deflated",
    },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.stub.StubApp", "a.a"],
        extraStrings: ["DexGuard", "guardsquare"],
        extraTypes: ["Ldalvik/system/InMemoryDexClassLoader;"],
      }),
      method: "deflated",
    },
    { name: "assets/classes.dex", data: buildFullDex({ classNames: ["hidden.Payload"] }), method: "deflated" },
    { name: "assets/payload.bin", data: highEntropyBytes(4096, 0xabcdef01), method: "stored" },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "obfuscation.classification").value, "packed_or_encrypted_dex");
  const tools = metric(evidence, "obfuscation.detected_tools").value;
  const dexguard = tools.find((t) => t.id === "dexguard");
  assert.ok(dexguard);
  assert.equal(dexguard.confidence, "high");
  assert.ok(dexguard.evidence.some((e) => String(e).includes("DexGuard") || String(e).includes("guardsquare")));
  const jiagu = tools.find((t) => t.id === "qihoo_jiagu");
  assert.ok(jiagu);
  assert.equal(jiagu.confidence, "high");
});

test("query --view obfuscation and inspect --summary expose native encryption fields", () => {
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({ classNames: ["com.example.App"], extraStrings: ['~~D8{"min-api":21}'] }),
      method: "deflated",
    },
    {
      name: "lib/arm64-v8a/libenc.so",
      data: buildElf({ omitSymtab: true, highEntropyText: true, textSize: 8192, rwx: true, jniOnLoad: true, exports: [] }),
      method: "stored",
    },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  const view = run(["query", apk, "--view", "obfuscation"]);
  assert.equal(view.status, 0, view.stderr);
  const body = JSON.parse(view.stdout);
  assert.equal(body.view, "obfuscation");
  assert.ok(Array.isArray(body.nativeLibraries));
  const lib = body.nativeLibraries.find((n) => n.path === "lib/arm64-v8a/libenc.so");
  assert.ok(lib);
  assert.equal(lib.hasRwxLoadSegment, true);
  assert.equal(lib.suspectedEncryptedOrPacked, true);
  assert.ok(lib.execEntropy >= 7.4 || metric(evidence, "elf.library.text_entropy", "lib/arm64-v8a/libenc.so").value >= 7.4);

  const fromJson = run(["query", writeEvidence(evidence), "--view", "obfuscation"]);
  assert.equal(fromJson.status, 0, fromJson.stderr);
  assert.equal(JSON.parse(fromJson.stdout).classification, body.classification);

  const summary = run(["inspect", apk, "--summary"]);
  assert.equal(summary.status, 0, summary.stderr);
  const summaryBody = JSON.parse(summary.stdout);
  assert.equal(summaryBody.obfuscation.view, "obfuscation");
  assert.ok(summaryBody.limitations.length > 0);
});

test("sectionless ELF with high-entropy PT_NOTE payload is flagged", () => {
  const elf = buildElf({
    sectionless: true,
    omitSymtab: true,
    jniOnLoad: true,
    exports: ["Java_com_example_Native_ping"],
    ptNoteHighEntropy: true,
    ptNoteSize: 8192,
  });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.equal(parsed.e_shnum, 0);
  assert.equal(parsed.text_entropy, null);
  assert.ok(parsed.max_note_or_non_load_entropy !== null && parsed.max_note_or_non_load_entropy >= 7.5);
  assert.equal(parsed.suspected_encrypted_or_packed, true);
  assert.ok(parsed.encryption_evidence.some((item) => item.includes("high_entropy_pt_note_payload")));

  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    { name: "classes.dex", data: buildFullDex({ classNames: ["com.example.App"], extraStrings: ['~~D8{"min-api":24}'] }), method: "deflated" },
    { name: "lib/arm64-v8a/libnote.so", data: elf, method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "elf.library.suspected_encrypted_or_packed", "lib/arm64-v8a/libnote.so").value, true);
  assert.ok(metric(evidence, "elf.library.max_note_or_non_load_entropy", "lib/arm64-v8a/libnote.so").value >= 7.5);
  assert.ok(metric(evidence, "elf.library.encryption_evidence", "lib/arm64-v8a/libnote.so").value.some((item) => String(item).includes("high_entropy_pt_note_payload")));
});

test("manufacturedexpectations does not trigger Redex detection", () => {
  assert.equal(redexMarkerIn("manufacturedexpectations"), null);
  assert.equal(scanDexCompilerMarkers(["manufacturedexpectations"]).some((m) => m.kind === "redex"), false);
  assert.equal(redexMarkerIn("$redex_init_class"), "$redex_init_class");
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", "com.example.MainActivity"],
        extraStrings: ["manufacturedexpectations", '~~D8{"min-api":24}'],
      }),
      method: "deflated",
    },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  const tools = metric(evidence, "obfuscation.detected_tools").value;
  assert.equal(tools.some((t) => t.id === "redex"), false);
  assert.equal(metric(evidence, "obfuscation.compiler_markers").value.some((m) => String(m).toLowerCase().includes("redex")), false);
});

test("Go .noptrdata high entropy does not flag native encryption when .text entropy is normal", () => {
  const elf = buildElf({
    omitSymtab: true,
    jniOnLoad: true,
    exports: ["Java_com_example_Native_ping"],
    goNoptrdataHighEntropy: true,
    goNoptrdataSize: 8192,
  });
  const parsed = parseElf(new BufferSource(elf), "arm64-v8a");
  assert.ok(parsed.text_entropy !== null && parsed.text_entropy < 7.4);
  assert.equal(parsed.suspected_encrypted_or_packed, false);
  assert.equal(parsed.high_entropy_nonstandard_sections.includes(".noptrdata"), false);
});

test("sectionless Superpack libs.so carrier is not classified as hardened by itself", () => {
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", "com.example.MainActivity"],
        extraStrings: ['~~D8{"min-api":24}'],
      }),
      method: "deflated",
    },
    {
      name: "lib/arm64-v8a/libs.so",
      data: buildElf({
        sectionless: true,
        omitSymtab: true,
        jniOnLoad: false,
        exports: ["_superpack_archive_start", "_superpack_archive_end", "_superpack_archive_size"],
      }),
      method: "stored",
    },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.notEqual(metric(evidence, "obfuscation.classification").value, "hardened_or_commercial_obfuscator");
  assert.notEqual(metric(evidence, "obfuscation.classification").value, "packed_or_encrypted_dex");
  assert.equal(metric(evidence, "obfuscation.classification").value, "none_or_d8");
});

test("valid asset helper DEX plus compressed pak/bin assets is not packed_or_encrypted_dex", () => {
  const compressedBin = gzipSync(highEntropyBytes(4096, 0x55aa55aa));
  const apk = writeTempApk([
    { name: "AndroidManifest.xml", data: buildManifest({ extractNativeLibs: true, applicationName: "com.example.App" }), method: "deflated" },
    {
      name: "classes.dex",
      data: buildFullDex({
        classNames: ["com.example.App", "com.example.MainActivity"],
        extraStrings: ['~~D8{"min-api":24}'],
      }),
      method: "deflated",
    },
    {
      name: "assets/webapk8.dex",
      data: buildFullDex({ classNames: ["org.chromium.webapk.Helper"] }),
      method: "deflated",
    },
    { name: "assets/resources.pak", data: highEntropyBytes(4096, 0x11111111), method: "stored" },
    { name: "assets/resources.bin", data: compressedBin, method: "stored" },
    { name: "lib/arm64-v8a/libdemo.so", data: buildElf({ omitSymtab: true, jniOnLoad: true, exports: ["Java_com_example_Native_ping"] }), method: "stored" },
  ], { alignStored: true });
  const evidence = inspectJson(apk);
  assert.equal(metric(evidence, "dex.asset.count").value, 1);
  assert.equal(metric(evidence, "obfuscation.assets.high_entropy_count").value, 0);
  assert.notEqual(metric(evidence, "obfuscation.classification").value, "packed_or_encrypted_dex");
  assert.equal(metric(evidence, "obfuscation.classification").value, "none_or_d8");
});
