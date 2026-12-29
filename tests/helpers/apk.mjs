import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildManifest } from "./axml.mjs";
import { buildDex } from "./dex.mjs";
import { buildElf } from "./elf.mjs";
import { buildZip } from "./zip.mjs";

export function writeTempApk(entries, options = {}) {
  const dir = mkdtempSync(join(tmpdir(), "reapk-"));
  const path = join(dir, options.filename ?? "fixture.apk");
  writeFileSync(path, buildZip(entries, options));
  return path;
}

export function defaultEntries(overrides = {}) {
  const manifest = buildManifest({
    extractNativeLibs: Object.prototype.hasOwnProperty.call(overrides, "extractNativeLibs")
      ? overrides.extractNativeLibs
      : false,
    leanback: overrides.leanback ?? false,
    liveTv: overrides.liveTv ?? false,
    leanbackLauncher: overrides.leanbackLauncher ?? false,
    package: overrides.package,
    versionName: overrides.versionName,
    versionCode: overrides.versionCode,
    split: overrides.split,
    applicationName: overrides.applicationName,
  });
  const dex = buildDex(overrides.dexCounts ?? {});
  const elf = buildElf({
    class: 64,
    machine: 183,
    pAlign: overrides.pAlign ?? 16384,
    vaddrBias: overrides.vaddrBias ?? 0,
    omitSymtab: overrides.omitSymtab ?? true,
    symtabCount: overrides.symtabCount ?? 0,
    jniOnLoad: overrides.jniOnLoad ?? true,
    exports: overrides.exports ?? ["Java_com_example_Native_ping"],
    undefinedJava: overrides.undefinedJava ?? [],
    withText: overrides.withText ?? true,
    needed: overrides.needed ?? ["libc.so"],
  });
  const libMethod = overrides.libMethod ?? "stored";
  const entries = [
    { name: "AndroidManifest.xml", data: manifest, method: "deflated" },
    { name: "classes.dex", data: dex, method: "deflated" },
    { name: "lib/arm64-v8a/libdemo.so", data: elf, method: libMethod },
  ];
  if (overrides.assetDex) {
    entries.push({ name: "assets/webapk.dex", data: buildDex({ method_ids: 105, class_defs: 28 }), method: "deflated" });
  }
  if (overrides.extra) {
    entries.push(...overrides.extra);
  }
  return entries;
}

export function writeDefaultApk(overrides = {}, zipOptions = {}) {
  const alignStored = zipOptions.alignStored ?? (overrides.libMethod ?? "stored") === "stored";
  return writeTempApk(defaultEntries(overrides), { ...zipOptions, alignStored });
}
