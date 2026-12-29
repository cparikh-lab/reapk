import { basename } from "node:path";
import {
  ANALYZER_NAME,
  ANALYZER_VERSION,
  EVIDENCE_SCHEMA,
  hashCanonical,
  observationId,
  type Coverage,
  type EntryHash,
  type EvidenceV2,
  type LayerCoverage,
  type Limitation,
  type Observation,
  type ObservationValue,
  type Subject,
} from "../../contract/src/index.js";
import { DEFAULT_LIMITS, type AnalyzerLimits } from "./limits.js";
import { parseAndroidManifest, type ManifestInfo } from "./parsers/axml.js";
import { detectContainers, isPackedNativeContainerName, loadDetectorCatalog } from "./parsers/containers.js";
import { isAssetDexName, isRootDexName, parseDexHeader } from "./parsers/dex.js";
import { parseAbiFromPath, parseElf } from "./parsers/elf.js";
import {
  apkSha256,
  closeZip,
  duplicateNameCount,
  entrySource,
  hashEntryUncompressed,
  inflateEntry,
  isNativeLibName,
  lastEntriesByName,
  openZip,
  storedAlignment16kb,
  type ZipEntry,
} from "./parsers/zip.js";
import { findProjectRoot } from "./paths.js";

export class InspectError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InspectError";
  }
}

export interface InspectOptions {
  baseApk?: string;
}

export type ExtractNativeLibsOrigin =
  | "declared"
  | "inherited_from_base"
  | "not_declared_in_split"
  | "absent";

function obs(
  metric: string,
  subject: Subject,
  value: ObservationValue,
  unit: string | null,
  basis: "measured" | "derived",
): Observation {
  return {
    id: observationId(metric, subject.kind, subject.id),
    metric,
    subject,
    value,
    unit,
    basis,
  };
}

function coverage(status: LayerCoverage["status"], inspected: number, total: number, notes?: string): LayerCoverage {
  const layer: LayerCoverage = { status, inspected, total };
  if (notes !== undefined) {
    layer.notes = notes;
  }
  return layer;
}

function analyzerConfigHash(limits: AnalyzerLimits, catalogVersion: string): string {
  return hashCanonical({
    analyzer: ANALYZER_NAME,
    version: ANALYZER_VERSION,
    schema: EVIDENCE_SCHEMA,
    limits,
    detector_catalog_version: catalogVersion,
    parsers: ["zip", "axml", "dex", "elf", "containers"],
  });
}

function readManifestFromApk(apkPath: string, limits: AnalyzerLimits): ManifestInfo {
  const archive = openZip(apkPath, limits);
  try {
    const byName = lastEntriesByName(archive.entries);
    const manifestEntry = byName.get("AndroidManifest.xml");
    if (!manifestEntry) {
      throw new InspectError(`AndroidManifest.xml is missing from ${apkPath}`);
    }
    if (manifestEntry.uncompressed_bytes > limits.max_manifest_bytes) {
      throw new InspectError("manifest exceeds size limit");
    }
    return parseAndroidManifest(inflateEntry(archive, manifestEntry, limits));
  } finally {
    closeZip(archive);
  }
}

export function inspectApk(
  apkPath: string,
  limits: AnalyzerLimits = DEFAULT_LIMITS,
  options: InspectOptions = {},
): EvidenceV2 {
  const root = findProjectRoot();
  const catalog = loadDetectorCatalog(root);
  const archive = openZip(apkPath, limits);
  try {
    const sha = apkSha256(archive);
    const observations: Observation[] = [];
    const limitations: Limitation[] = [];
    const apkSubject: Subject = { kind: "apk", id: sha };

    observations.push(obs("apk.byte_length", apkSubject, archive.source.size, "bytes", "measured"));
    observations.push(obs("apk.sha256", apkSubject, sha, null, "measured"));
    observations.push(obs("zip.entry_count", apkSubject, archive.entries.length, "entries", "measured"));
    observations.push(obs("zip.zip64", apkSubject, archive.zip64, null, "measured"));

    const dups = duplicateNameCount(archive.entries);
    observations.push(obs("zip.duplicate_name_count", apkSubject, dups, "names", "derived"));
    if (dups > 0) {
      limitations.push({
        code: "ZIP_DUPLICATE_ENTRIES",
        message: "The archive contains duplicate ZIP entry names. Inspection uses the last occurrence of each name.",
        layers: ["zip"],
        observation_ids: [observationId("zip.duplicate_name_count", "apk", sha)],
      });
    }

    const entryHashes: EntryHash[] = [];
    let zipInspected = 0;
    for (const entry of archive.entries) {
      const hash = hashEntryUncompressed(archive, entry, limits);
      const rec: EntryHash = {
        name: entry.name,
        sha256: hash,
        uncompressed_bytes: entry.uncompressed_bytes,
        compressed_bytes: entry.compressed_bytes,
        method: entry.method_name,
      };
      if (entry.occurrence > 0) {
        rec.occurrence = entry.occurrence;
      }
      entryHashes.push(rec);
      zipInspected += 1;
    }

    const byName = lastEntriesByName(archive.entries);
    const names = [...byName.keys()];

    // Manifest
    let manifestCoverage = coverage("failed", 0, 1, "AndroidManifest.xml missing or unreadable");
    let pkg: string | null = null;
    let versionName: string | null = null;
    let versionCode: number | null = null;
    const manifestEntry = byName.get("AndroidManifest.xml");
    if (manifestEntry) {
      try {
        if (manifestEntry.uncompressed_bytes > limits.max_manifest_bytes) {
          throw new InspectError("manifest exceeds size limit");
        }
        const manifestBuf = inflateEntry(archive, manifestEntry, limits);
        const manifest = parseAndroidManifest(manifestBuf);
        pkg = manifest.package_name;
        versionName = manifest.version_name;
        versionCode = manifest.version_code;
        const ms: Subject = { kind: "manifest", id: "AndroidManifest.xml" };
        observations.push(obs("manifest.package", ms, manifest.package_name, null, "measured"));
        observations.push(obs("manifest.version_name", ms, manifest.version_name, null, "measured"));
        observations.push(obs("manifest.version_code", ms, manifest.version_code, null, "measured"));
        observations.push(obs("manifest.min_sdk", ms, manifest.min_sdk, null, "measured"));
        observations.push(obs("manifest.target_sdk", ms, manifest.target_sdk, null, "measured"));
        observations.push(obs("manifest.split_name", ms, manifest.split_name, null, "measured"));
        observations.push(obs("manifest.is_split_apk", ms, manifest.is_split_apk, null, "derived"));
        let extractNativeLibs = manifest.extract_native_libs;
        let extractOrigin: ExtractNativeLibsOrigin =
          extractNativeLibs === null ? (manifest.is_split_apk ? "not_declared_in_split" : "absent") : "declared";
        let extractBasis: "measured" | "derived" = "measured";
        if (extractNativeLibs === null && options.baseApk) {
          const baseManifest = readManifestFromApk(options.baseApk, limits);
          if (baseManifest.extract_native_libs !== null) {
            extractNativeLibs = baseManifest.extract_native_libs;
            extractOrigin = "inherited_from_base";
            extractBasis = "derived";
          }
        }
        observations.push(obs("manifest.extract_native_libs", ms, extractNativeLibs, null, extractBasis));
        observations.push(obs("manifest.extract_native_libs_origin", ms, extractOrigin, null, "derived"));
        observations.push(obs("manifest.leanback", ms, manifest.leanback, null, "measured"));
        observations.push(obs("manifest.live_tv", ms, manifest.live_tv, null, "measured"));
        observations.push(obs("manifest.leanback_launcher", ms, manifest.leanback_launcher, null, "measured"));
        manifestCoverage = coverage("complete", 1, 1);
        if (extractOrigin === "not_declared_in_split") {
          limitations.push({
            code: "MANIFEST_EXTRACT_NATIVE_LIBS_NOT_DECLARED_IN_SPLIT",
            message:
              "This APK is a split and does not declare extractNativeLibs. Android inherits the value from the base APK. Supply --base to resolve it.",
            layers: ["manifest"],
            observation_ids: [
              observationId("manifest.extract_native_libs", "manifest", "AndroidManifest.xml"),
              observationId("manifest.extract_native_libs_origin", "manifest", "AndroidManifest.xml"),
            ],
          });
        } else if (extractOrigin === "absent") {
          limitations.push({
            code: "MANIFEST_EXTRACT_NATIVE_LIBS_ABSENT",
            message: "extractNativeLibs was not present in the binary manifest. Default packaging behavior is not assumed.",
            layers: ["manifest"],
            observation_ids: [observationId("manifest.extract_native_libs", "manifest", "AndroidManifest.xml")],
          });
        } else if (extractOrigin === "inherited_from_base") {
          limitations.push({
            code: "MANIFEST_EXTRACT_NATIVE_LIBS_INHERITED_FROM_BASE",
            message: "extractNativeLibs was inherited from the supplied base APK because this split did not declare it.",
            layers: ["manifest"],
            observation_ids: [
              observationId("manifest.extract_native_libs", "manifest", "AndroidManifest.xml"),
              observationId("manifest.extract_native_libs_origin", "manifest", "AndroidManifest.xml"),
            ],
          });
        }
      } catch (err) {
        manifestCoverage = coverage("failed", 0, 1, err instanceof Error ? err.message : "manifest parse failed");
        limitations.push({
          code: "MANIFEST_PARSE_FAILED",
          message: "Binary AndroidManifest.xml could not be decoded.",
          layers: ["manifest"],
          observation_ids: [],
        });
      }
    } else {
      limitations.push({
        code: "MANIFEST_MISSING",
        message: "AndroidManifest.xml is not present in the archive.",
        layers: ["manifest"],
        observation_ids: [],
      });
    }

    // Native ZIP alignment
    const nativeEntries = [...byName.values()].filter((e) => isNativeLibName(e.name) && !e.is_directory);
    let stored = 0;
    let deflated = 0;
    let storedAligned = 0;
    let storedMisaligned = 0;
    for (const entry of nativeEntries) {
      const zs: Subject = { kind: "zip_entry", id: entry.name };
      observations.push(obs("zip.entry.method", zs, entry.method_name, null, "measured"));
      observations.push(obs("zip.entry.data_offset", zs, entry.data_offset, "bytes", "measured"));
      const aligned = storedAlignment16kb(entry);
      if (entry.method_name === "stored") {
        stored += 1;
        observations.push(obs("zip.entry.stored_aligned_16kb", zs, aligned === true, null, "derived"));
        if (aligned) storedAligned += 1;
        else storedMisaligned += 1;
      } else if (entry.method_name === "deflated") {
        deflated += 1;
      }
    }
    observations.push(obs("zip.native.stored_count", apkSubject, stored, "entries", "derived"));
    observations.push(obs("zip.native.deflated_count", apkSubject, deflated, "entries", "derived"));
    observations.push(obs("zip.native.stored_aligned_16kb_count", apkSubject, storedAligned, "entries", "derived"));
    observations.push(obs("zip.native.stored_misaligned_count", apkSubject, storedMisaligned, "entries", "derived"));

    // DEX
    const rootDex = [...byName.values()].filter((e) => isRootDexName(e.name));
    const assetDex = [...byName.values()].filter((e) => isAssetDexName(e.name));
    observations.push(obs("dex.root.count", apkSubject, rootDex.length, "files", "measured"));
    observations.push(obs("dex.asset.count", apkSubject, assetDex.length, "files", "measured"));
    let dexInspected = 0;
    const dexFailed: string[] = [];
    const inspectDex = (entry: ZipEntry, role: "root" | "asset") => {
      try {
        const header = parseDexHeader(entrySource(archive, entry, limits));
        const ds: Subject = { kind: "dex", id: entry.name };
        observations.push(obs("dex.file.role", ds, role, null, "derived"));
        observations.push(obs("dex.file.version", ds, header.version, null, "measured"));
        observations.push(obs("dex.file.string_ids", ds, header.string_ids, "ids", "measured"));
        observations.push(obs("dex.file.type_ids", ds, header.type_ids, "ids", "measured"));
        observations.push(obs("dex.file.proto_ids", ds, header.proto_ids, "ids", "measured"));
        observations.push(obs("dex.file.field_ids", ds, header.field_ids, "ids", "measured"));
        observations.push(obs("dex.file.method_ids", ds, header.method_ids, "ids", "measured"));
        observations.push(obs("dex.file.class_defs", ds, header.class_defs, "ids", "measured"));
        observations.push(obs("dex.file.string_ids_headroom", ds, header.string_ids_headroom, "ids", "derived"));
        observations.push(obs("dex.file.type_ids_headroom", ds, header.type_ids_headroom, "ids", "derived"));
        observations.push(obs("dex.file.proto_ids_headroom", ds, header.proto_ids_headroom, "ids", "derived"));
        observations.push(obs("dex.file.field_ids_headroom", ds, header.field_ids_headroom, "ids", "derived"));
        observations.push(obs("dex.file.method_ids_headroom", ds, header.method_ids_headroom, "ids", "derived"));
        dexInspected += 1;
      } catch (err) {
        dexFailed.push(`${entry.name}: ${err instanceof Error ? err.message : "parse failed"}`);
      }
    };
    for (const entry of rootDex) inspectDex(entry, "root");
    for (const entry of assetDex) inspectDex(entry, "asset");
    if (assetDex.length > 0) {
      limitations.push({
        code: "ASSET_DEX_DISTINCT",
        message: "DEX files outside the root classes*.dex set are reported separately and are not part of the application multidex budget by default.",
        layers: ["dex"],
        observation_ids: [observationId("dex.asset.count", "apk", sha)],
      });
    }
    if (dexFailed.length > 0) {
      limitations.push({
        code: "DEX_PARSE_FAILED",
        message: `One or more DEX headers could not be parsed: ${dexFailed.join("; ")}`,
        layers: ["dex"],
        observation_ids: [],
      });
    }
    const dexTotal = rootDex.length + assetDex.length;
    const dexCoverage =
      dexTotal === 0
        ? coverage("complete", 0, 0, "no DEX files")
        : dexFailed.length === 0
          ? coverage("complete", dexInspected, dexTotal)
          : coverage("partial", dexInspected, dexTotal);

    // ELF
    observations.push(obs("elf.library.count", apkSubject, nativeEntries.length, "libraries", "measured"));
    let elfInspected = 0;
    const elfFailed: string[] = [];
    const allExports: string[] = [];
    const abis = new Set<string>();
    for (const entry of nativeEntries) {
      const abi = parseAbiFromPath(entry.name);
      if (abi) abis.add(abi);
      try {
        const source = entrySource(archive, entry, limits);
        const elf = parseElf(source, abi);
        const es: Subject = { kind: "elf", id: entry.name };
        const libHash = entryHashes.find((h) => h.name === entry.name && (h.occurrence ?? 0) === entry.occurrence)?.sha256 ?? "";
        observations.push(obs("elf.library.sha256", es, libHash, null, "measured"));
        observations.push(obs("elf.library.class", es, elf.class, "bits", "measured"));
        observations.push(obs("elf.library.machine", es, elf.machine, null, "measured"));
        observations.push(obs("elf.library.abi", es, elf.abi, null, "derived"));
        observations.push(obs("elf.library.abi_match", es, elf.abi_match, null, "derived"));
        observations.push(obs("elf.library.pt_load_16kb", es, elf.pt_load_16kb, null, "derived"));
        observations.push(obs("elf.library.section_headers_present", es, elf.section_headers_present, null, "derived"));
        observations.push(obs("elf.library.symtab_hygiene", es, elf.symtab_hygiene, null, "derived"));
        observations.push(obs("elf.library.symtab_count", es, elf.symtab_count, "symbols", "measured"));
        observations.push(obs("elf.library.dynsym_count", es, elf.dynsym_count_known ? elf.dynsym_count : null, "symbols", "measured"));
        observations.push(obs("elf.library.dynsym_count_known", es, elf.dynsym_count_known, null, "derived"));
        observations.push(obs("elf.library.dt_needed", es, elf.dt_needed, null, "measured"));
        observations.push(obs("elf.library.jni_onload", es, elf.jni_onload, null, "measured"));
        observations.push(obs("elf.library.java_exports_defined_count", es, elf.java_exports_defined.length, "symbols", "derived"));
        observations.push(obs("elf.library.java_exports_undefined_count", es, elf.java_exports_undefined.length, "symbols", "derived"));
        observations.push(obs("elf.library.text_bytes", es, elf.text_bytes, "bytes", "measured"));
        observations.push(obs("elf.library.jni_density_per_mib_text", es, elf.jni_density_per_mib_text, "exports_per_mib", "derived"));
        if (!elf.has_text) {
          limitations.push({
            code: "ELF_TEXT_ABSENT",
            message: `${entry.name} has no .text section. JNI density is unknown and is not reported as zero.`,
            layers: ["elf"],
            observation_ids: [observationId("elf.library.jni_density_per_mib_text", "elf", entry.name)],
          });
        }
        if (!elf.section_headers_present) {
          limitations.push({
            code: "ELF_SECTION_HEADERS_ABSENT",
            message: `${entry.name} has no usable section headers, so .symtab and .debug_* absence cannot be verified. Strip hygiene is unknown.`,
            layers: ["elf"],
            observation_ids: [observationId("elf.library.symtab_hygiene", "elf", entry.name)],
          });
        }
        if (!elf.dynsym_count_known) {
          limitations.push({
            code: "ELF_DYNSYM_COUNT_UNKNOWN",
            message: `${entry.name} dynamic symbol count could not be derived from section headers or hash tables.`,
            layers: ["elf"],
            observation_ids: [observationId("elf.library.dynsym_count", "elf", entry.name)],
          });
        }
        for (const exportName of elf.defined_exports) {
          allExports.push(exportName);
        }
        elfInspected += 1;
      } catch (err) {
        elfFailed.push(`${entry.name}: ${err instanceof Error ? err.message : "parse failed"}`);
      }
    }
    observations.push(obs("elf.abi.count", apkSubject, abis.size, "abis", "derived"));
    if (elfFailed.length > 0) {
      limitations.push({
        code: "ELF_PARSE_FAILED",
        message: `One or more native libraries could not be parsed: ${elfFailed.join("; ")}`,
        layers: ["elf"],
        observation_ids: [],
      });
    }
    const elfCoverage =
      nativeEntries.length === 0
        ? coverage("complete", 0, 0, "no native libraries in lib/<abi>/")
        : elfFailed.length === 0
          ? coverage("complete", elfInspected, nativeEntries.length)
          : coverage("partial", elfInspected, nativeEntries.length);

    // Containers
    const hits = detectContainers(catalog, names, allExports);
    observations.push(obs("container.detected_count", apkSubject, hits.length, "containers", "derived"));
    observations.push(
      obs(
        "container.detected_ids",
        apkSubject,
        hits.map((h) => h.id),
        null,
        "derived",
      ),
    );
    const packedNative = names.filter((n) => isPackedNativeContainerName(n));
    observations.push(obs("container.packed_native_uninspected", apkSubject, packedNative.length > 0, null, "derived"));
    observations.push(obs("container.packed_native_names", apkSubject, packedNative, null, "derived"));
    const nativeCoverageComplete = hits.length === 0 && elfFailed.length === 0 && packedNative.length === 0;
    observations.push(obs("container.native_coverage_complete", apkSubject, nativeCoverageComplete, null, "derived"));
    for (const hit of hits) {
      const cs: Subject = { kind: "container", id: hit.id };
      observations.push(obs("container.hit.label", cs, hit.label, null, "derived"));
      observations.push(obs("container.hit.markers", cs, hit.matched_markers, null, "derived"));
    }
    if (hits.length > 0 || packedNative.length > 0) {
      limitations.push({
        code: "CONTAINER_UNINSPECTED",
        message:
          "One or more inferred native containers or frameworks were detected. Nested payloads were not unpacked, so native coverage is incomplete.",
        layers: ["containers", "elf"],
        observation_ids: [observationId("container.native_coverage_complete", "apk", sha)],
      });
    }
    if (packedNative.length > 0) {
      limitations.push({
        code: "PACKED_NATIVE_CONTAINER_UNINSPECTED",
        message: `Packed native library containers were found (${packedNative.join(", ")}). Inner ELF libraries were not inspected statically.`,
        layers: ["containers", "elf"],
        observation_ids: [observationId("container.packed_native_uninspected", "apk", sha)],
      });
    }
    limitations.push({
      code: "STATIC_ONLY",
      message: "Results describe static ZIP, manifest, DEX header, and ELF structure. Runtime loading, RegisterNatives binding, and signature verification are out of scope.",
      layers: ["zip", "manifest", "dex", "elf", "containers"],
      observation_ids: [],
    });
    limitations.push({
      code: "NO_DISK_EXTRACT",
      message: "Archive entries were read from the APK file descriptor. Entries were never extracted to disk paths derived from archive names.",
      layers: ["zip"],
      observation_ids: [],
    });

    const zipCoverage = coverage("complete", zipInspected, archive.entries.length);
    const containerCoverage = coverage("complete", hits.length, hits.length, "detector catalog applied; nested payloads not unpacked");

    const cov: Coverage = {
      zip: zipCoverage,
      manifest: manifestCoverage,
      dex: dexCoverage,
      elf: elfCoverage,
      containers: containerCoverage,
    };

    const evidence: EvidenceV2 = {
      schema: EVIDENCE_SCHEMA,
      target: {
        kind: "apk",
        filename: basename(apkPath),
        sha256: sha,
        byte_length: archive.source.size,
        package: pkg,
        version_name: versionName,
        version_code: versionCode,
      },
      provenance: {
        apk_sha256: sha,
        apk_byte_length: archive.source.size,
        analyzer: {
          name: ANALYZER_NAME,
          version: ANALYZER_VERSION,
          config_hash: analyzerConfigHash(limits, catalog.version),
        },
        entries: entryHashes,
      },
      coverage: cov,
      observations,
      limitations,
    };
    return evidence;
  } finally {
    closeZip(archive);
  }
}

export function queryEvidence(
  evidence: EvidenceV2,
  layer?: string,
  metric?: string,
): { observations: Observation[]; limitations: Limitation[] } {
  let observations = evidence.observations;
  if (layer) {
    observations = observations.filter((o) => metricLayer(o.metric) === layer);
  }
  if (metric) {
    observations = observations.filter((o) => o.metric === metric);
  }
  const ids = new Set(observations.map((o) => o.id));
  const limitations = evidence.limitations.filter((lim) => {
    if (layer && !lim.layers.includes(layer as Limitation["layers"][number])) {
      return lim.observation_ids.some((id) => ids.has(id));
    }
    if (lim.observation_ids.length === 0) {
      return !layer || lim.layers.includes(layer as Limitation["layers"][number]);
    }
    return lim.observation_ids.some((id) => ids.has(id)) || (!metric && (!layer || lim.layers.includes(layer as Limitation["layers"][number])));
  });
  return { observations, limitations };
}

function metricLayer(metric: string): string {
  if (metric.startsWith("apk.") || metric.startsWith("zip.")) return "zip";
  if (metric.startsWith("manifest.")) return "manifest";
  if (metric.startsWith("dex.")) return "dex";
  if (metric.startsWith("elf.")) return "elf";
  if (metric.startsWith("container.")) return "containers";
  return "zip";
}
