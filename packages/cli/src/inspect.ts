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
import { DEFAULT_LIMITS, MAX_ASSET_ENTROPY_BYTES, type AnalyzerLimits } from "./limits.js";
import { parseAndroidManifest, type ManifestInfo } from "./parsers/axml.js";
import { detectContainers, isPackedNativeContainerName, loadDetectorCatalog } from "./parsers/containers.js";
import {
  isAssetDexName,
  isRootDexName,
  parseDexHeader,
  parseDexStructure,
  scanDexBytesForMarkers,
  scanDexCompilerMarkers,
} from "./parsers/dex.js";
import { parseAbiFromPath, parseElf } from "./parsers/elf.js";
import {
  detectObfuscation,
  loadObfuscationCatalog,
  type AssetScanInput,
  type DexScanInput,
  type ElfScanInput,
  type ObfuscationReport,
} from "./parsers/obfuscation.js";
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

function analyzerConfigHash(limits: AnalyzerLimits, catalogVersion: string, obfuscationCatalogVersion: string): string {
  return hashCanonical({
    analyzer: ANALYZER_NAME,
    version: ANALYZER_VERSION,
    schema: EVIDENCE_SCHEMA,
    limits,
    detector_catalog_version: catalogVersion,
    obfuscation_catalog_version: obfuscationCatalogVersion,
    parsers: ["zip", "axml", "dex", "elf", "containers", "obfuscation"],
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
  const obfuscationCatalog = loadObfuscationCatalog(root);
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
    let applicationName: string | null = null;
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
        applicationName = manifest.application_name;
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
        observations.push(obs("manifest.application_name", ms, manifest.application_name, null, "measured"));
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
    const dexScans: DexScanInput[] = [];
    const inspectDex = (entry: ZipEntry, role: "root" | "asset") => {
      try {
        const source = entrySource(archive, entry, limits);
        const header = parseDexHeader(source);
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
        try {
          const structure = parseDexStructure(source);
          dexScans.push({
            name: entry.name,
            role,
            markers: scanDexCompilerMarkers(structure.strings),
            classDescriptors: structure.class_descriptors,
            typeDescriptors: structure.type_descriptors,
            parseError: structure.strings_truncated ? "one or more DEX strings could not be decoded" : null,
          });
        } catch (tableErr) {
          dexScans.push({
            name: entry.name,
            role,
            markers: scanDexBytesForMarkers(source),
            classDescriptors: null,
            typeDescriptors: null,
            parseError: tableErr instanceof Error ? tableErr.message : "DEX tables unparsed",
          });
        }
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
    const elfScans: ElfScanInput[] = [];
    for (const entry of nativeEntries) {
      const abi = parseAbiFromPath(entry.name);
      if (abi) abis.add(abi);
      try {
        const source = entrySource(archive, entry, limits);
        const elf = parseElf(source, abi);
        elfScans.push({ path: entry.name, size: entry.uncompressed_bytes, elf, parseError: null });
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
        observations.push(obs("elf.library.exec_entropy", es, elf.exec_entropy, "bits_per_byte", "measured"));
        observations.push(obs("elf.library.text_entropy", es, elf.text_entropy, "bits_per_byte", "measured"));
        observations.push(obs("elf.library.max_load_segment_entropy", es, elf.max_load_segment_entropy, "bits_per_byte", "measured"));
        observations.push(obs("elf.library.max_note_or_non_load_entropy", es, elf.max_note_or_non_load_entropy, "bits_per_byte", "measured"));
        observations.push(obs("elf.library.has_rwx_load_segment", es, elf.has_rwx_load_segment, null, "derived"));
        observations.push(obs("elf.library.suspected_encrypted_or_packed", es, elf.suspected_encrypted_or_packed, null, "derived"));
        observations.push(obs("elf.library.packer_markers", es, elf.packer_markers, null, "measured"));
        observations.push(obs("elf.library.encryption_evidence", es, elf.encryption_evidence, null, "derived"));
        observations.push(obs("elf.library.e_shnum", es, elf.e_shnum, "sections", "measured"));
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
        const message = err instanceof Error ? err.message : "parse failed";
        elfFailed.push(`${entry.name}: ${message}`);
        elfScans.push({ path: entry.name, size: entry.uncompressed_bytes, elf: null, parseError: message });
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
    const assetScans: AssetScanInput[] = [];
    for (const entry of byName.values()) {
      if (!entry.name.startsWith("assets/") || entry.is_directory) {
        continue;
      }
      if (entry.uncompressed_bytes > MAX_ASSET_ENTROPY_BYTES) {
        assetScans.push({
          path: entry.name,
          size: entry.uncompressed_bytes,
          bytes: null,
          skipReason: "exceeds asset entropy scan size limit",
        });
        continue;
      }
      try {
        const bytes = inflateEntry(archive, entry, limits);
        assetScans.push({ path: entry.name, size: entry.uncompressed_bytes, bytes, skipReason: null });
      } catch (err) {
        assetScans.push({
          path: entry.name,
          size: entry.uncompressed_bytes,
          bytes: null,
          skipReason: err instanceof Error ? err.message : "asset read failed",
        });
      }
    }

    const obfuscation = detectObfuscation(obfuscationCatalog, {
      zipNames: names,
      applicationName,
      dexFiles: dexScans,
      elfFiles: elfScans,
      assets: assetScans,
    });
    emitObfuscationObservations(observations, apkSubject, obfuscation);
    for (const lim of obfuscation.limitations) {
      limitations.push({
        code: lim.code,
        message: lim.message,
        layers: lim.layers,
        observation_ids: [observationId("obfuscation.classification", "apk", sha)],
      });
    }

    limitations.push({
      code: "STATIC_ONLY",
      message: "Results describe static ZIP, manifest, DEX, ELF, and obfuscation structure. Runtime loading, RegisterNatives binding, and signature verification are out of scope.",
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
          config_hash: analyzerConfigHash(limits, catalog.version, obfuscationCatalog.version),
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
    if (layer === "obfuscation") {
      return lim.code.startsWith("OBFUSCATION_") || lim.observation_ids.some((id) => ids.has(id)) || lim.code === "STATIC_ONLY";
    }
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

function emitObfuscationObservations(observations: Observation[], apkSubject: Subject, report: ObfuscationReport): void {
  observations.push(obs("obfuscation.classification", apkSubject, report.classification, null, "derived"));
  observations.push(obs("obfuscation.classification_confidence", apkSubject, report.classificationConfidence, null, "derived"));
  observations.push(
    obs(
      "obfuscation.detected_tools",
      apkSubject,
      report.detectedTools.map((tool) => ({
        id: tool.id,
        name: tool.name,
        category: tool.category,
        confidence: tool.confidence,
        evidence: tool.evidence,
      })),
      null,
      "derived",
    ),
  );
  observations.push(obs("obfuscation.detected_tool_ids", apkSubject, report.detectedTools.map((t) => t.id), null, "derived"));
  observations.push(
    obs(
      "obfuscation.compiler_markers",
      apkSubject,
      report.compilerMarkers.map((m) => m.raw),
      null,
      "measured",
    ),
  );
  observations.push(obs("obfuscation.class.total_classes", apkSubject, report.classMetrics.totalClasses, "classes", "measured"));
  observations.push(obs("obfuscation.class.app_classes", apkSubject, report.classMetrics.appClasses, "classes", "derived"));
  observations.push(
    obs("obfuscation.class.short_obfuscated_classes", apkSubject, report.classMetrics.shortObfuscatedClasses, "classes", "derived"),
  );
  observations.push(obs("obfuscation.class.ratio", apkSubject, report.classMetrics.obfuscatedClassRatio, "ratio", "derived"));
  observations.push(obs("obfuscation.class.non_ascii", apkSubject, report.classMetrics.nonAsciiClassNames, "classes", "measured"));
  observations.push(obs("obfuscation.class.parsed", apkSubject, report.classMetrics.parsed, null, "derived"));
  observations.push(obs("obfuscation.class.classloader_signals", apkSubject, report.classMetrics.classloaderSignals, null, "measured"));
  observations.push(obs("obfuscation.res.total_entries", apkSubject, report.resourceMetrics.resTotalEntries, "entries", "measured"));
  observations.push(obs("obfuscation.res.shortened_entries", apkSubject, report.resourceMetrics.shortenedResEntries, "entries", "derived"));
  observations.push(obs("obfuscation.res.shortened_ratio", apkSubject, report.resourceMetrics.shortenedResRatio, "ratio", "derived"));
  observations.push(obs("obfuscation.res.flattened_r_directory", apkSubject, report.resourceMetrics.flattenedRDirectory, null, "derived"));
  observations.push(obs("obfuscation.res.aapt2_shortening", apkSubject, report.resourceMetrics.aapt2ResShortening, null, "derived"));
  observations.push(obs("obfuscation.manifest.application_name", apkSubject, report.applicationName, null, "measured"));
  observations.push(obs("obfuscation.manifest.short_application_name", apkSubject, report.shortApplicationName, null, "derived"));
  observations.push(obs("obfuscation.native.sectionless_elf_paths", apkSubject, report.sectionlessElfPaths, null, "derived"));
  observations.push(obs("obfuscation.native.sectionless_elf_count", apkSubject, report.sectionlessElfPaths.length, "libraries", "derived"));
  observations.push(obs("obfuscation.native.short_hex_libs", apkSubject, report.shortHexNativeLibs, null, "derived"));
  observations.push(obs("obfuscation.native.tiny_stub_libs", apkSubject, report.tinyStubNativeLibs, null, "derived"));
  observations.push(obs("obfuscation.native.jni_onload_only_libs", apkSubject, report.jniOnLoadOnlyLibs, null, "derived"));
  observations.push(obs("obfuscation.native.rasp_signals", apkSubject, report.raspSignals, null, "derived"));
  observations.push(obs("obfuscation.native.encrypted_or_packed_libs", apkSubject, report.encryptedNativeLibs, null, "derived"));
  observations.push(obs("obfuscation.native.rwx_libs", apkSubject, report.rwxNativeLibs, null, "derived"));
  observations.push(
    obs(
      "obfuscation.assets.high_entropy",
      apkSubject,
      report.highEntropyOpaqueAssets.map((a) => a.path),
      null,
      "derived",
    ),
  );
  observations.push(obs("obfuscation.assets.high_entropy_count", apkSubject, report.highEntropyOpaqueAssets.length, "assets", "derived"));
  for (const tool of report.detectedTools) {
    const ds: Subject = { kind: "detector", id: tool.id };
    observations.push(obs("obfuscation.tool.name", ds, tool.name, null, "derived"));
    observations.push(obs("obfuscation.tool.category", ds, tool.category, null, "derived"));
    observations.push(obs("obfuscation.tool.confidence", ds, tool.confidence, null, "derived"));
    observations.push(obs("obfuscation.tool.evidence", ds, tool.evidence, null, "measured"));
  }
  for (const lib of report.nativeLibs) {
    const es: Subject = { kind: "elf", id: lib.path };
    observations.push(obs("obfuscation.elf.exec_entropy", es, lib.execEntropy, "bits_per_byte", "measured"));
    observations.push(obs("obfuscation.elf.max_load_segment_entropy", es, lib.maxLoadSegmentEntropy, "bits_per_byte", "measured"));
    observations.push(obs("obfuscation.elf.max_note_or_non_load_entropy", es, lib.maxNoteOrNonLoadEntropy, "bits_per_byte", "measured"));
    observations.push(obs("obfuscation.elf.has_rwx_load_segment", es, lib.hasRwxLoadSegment, null, "derived"));
    observations.push(obs("obfuscation.elf.suspected_encrypted_or_packed", es, lib.suspectedEncryptedOrPacked, null, "derived"));
    observations.push(obs("obfuscation.elf.packer_markers", es, lib.packerMarkers, null, "measured"));
    observations.push(obs("obfuscation.elf.encryption_evidence", es, lib.encryptionEvidence, null, "derived"));
  }
}

export function obfuscationView(evidence: EvidenceV2): Record<string, unknown> {
  const observations = evidence.observations.filter((o) => o.metric.startsWith("obfuscation.") || o.metric.startsWith("elf.library.exec_") || o.metric.startsWith("elf.library.text_entropy") || o.metric.startsWith("elf.library.max_load") || o.metric.startsWith("elf.library.max_note") || o.metric.startsWith("elf.library.has_rwx") || o.metric.startsWith("elf.library.suspected") || o.metric.startsWith("elf.library.packer") || o.metric.startsWith("elf.library.encryption_evidence"));
  const ids = new Set(observations.map((o) => o.id));
  const limitations = evidence.limitations.filter(
    (lim) =>
      lim.code.startsWith("OBFUSCATION_") ||
      lim.observation_ids.some((id) => ids.has(id)) ||
      lim.code === "STATIC_ONLY",
  );
  const value = (metric: string) => evidence.observations.find((o) => o.metric === metric)?.value ?? null;
  return {
    schema: evidence.schema,
    target: evidence.target,
    view: "obfuscation",
    classification: value("obfuscation.classification"),
    classification_confidence: value("obfuscation.classification_confidence"),
    detectedTools: value("obfuscation.detected_tools"),
    metrics: {
      compilerMarkers: value("obfuscation.compiler_markers"),
      classObfuscationRatio: value("obfuscation.class.ratio"),
      totalClasses: value("obfuscation.class.total_classes"),
      appClasses: value("obfuscation.class.app_classes"),
      shortObfuscatedClasses: value("obfuscation.class.short_obfuscated_classes"),
      nonAsciiClassNames: value("obfuscation.class.non_ascii"),
      shortenedResRatio: value("obfuscation.res.shortened_ratio"),
      flattenedRDirectory: value("obfuscation.res.flattened_r_directory"),
      aapt2ResShortening: value("obfuscation.res.aapt2_shortening"),
      sectionlessElfCount: value("obfuscation.native.sectionless_elf_count"),
      sectionlessElfPaths: value("obfuscation.native.sectionless_elf_paths"),
      shortHexNativeLibs: value("obfuscation.native.short_hex_libs"),
      tinyStubNativeLibs: value("obfuscation.native.tiny_stub_libs"),
      jniOnLoadOnlyLibs: value("obfuscation.native.jni_onload_only_libs"),
      highEntropyOpaqueAssets: value("obfuscation.assets.high_entropy"),
      raspSignals: value("obfuscation.native.rasp_signals"),
      encryptedOrPackedNativeLibs: value("obfuscation.native.encrypted_or_packed_libs"),
      rwxNativeLibs: value("obfuscation.native.rwx_libs"),
    },
    nativeLibraries: evidence.observations
      .filter((o) => o.metric === "obfuscation.elf.exec_entropy")
      .map((o) => {
        const id = o.subject.id;
        const get = (metric: string) => evidence.observations.find((x) => x.metric === metric && x.subject.id === id)?.value ?? null;
        return {
          path: id,
          execEntropy: get("obfuscation.elf.exec_entropy"),
          maxLoadSegmentEntropy: get("obfuscation.elf.max_load_segment_entropy"),
          maxNoteOrNonLoadEntropy: get("obfuscation.elf.max_note_or_non_load_entropy"),
          hasRwxLoadSegment: get("obfuscation.elf.has_rwx_load_segment"),
          suspectedEncryptedOrPacked: get("obfuscation.elf.suspected_encrypted_or_packed"),
          packerMarkers: get("obfuscation.elf.packer_markers"),
          encryptionEvidence: get("obfuscation.elf.encryption_evidence"),
        };
      }),
    observations,
    limitations,
  };
}

export function inspectSummary(evidence: EvidenceV2): Record<string, unknown> {
  const value = (metric: string) => evidence.observations.find((o) => o.metric === metric)?.value ?? null;
  return {
    schema: evidence.schema,
    target: evidence.target,
    coverage: evidence.coverage,
    package: value("manifest.package"),
    version_name: value("manifest.version_name"),
    obfuscation: obfuscationView(evidence),
    limitations: evidence.limitations,
  };
}

function metricLayer(metric: string): string {
  if (metric.startsWith("apk.") || metric.startsWith("zip.")) return "zip";
  if (metric.startsWith("manifest.")) return "manifest";
  if (metric.startsWith("dex.")) return "dex";
  if (metric.startsWith("elf.")) return "elf";
  if (metric.startsWith("container.")) return "containers";
  if (metric.startsWith("obfuscation.")) return "obfuscation";
  return "zip";
}
