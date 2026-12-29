import { readFileSync } from "node:fs";
import { join } from "node:path";
import type { DetectionConfidence, ObfuscationClassification } from "../../../contract/src/index.js";
import { shannonEntropyBuffer } from "../entropy.js";
import {
  HIGH_ENTROPY_ASSET_MIN_BYTES,
  HIGH_ENTROPY_ASSET_THRESHOLD,
  MAX_ASSET_ENTROPY_BYTES,
  TINY_NATIVE_STUB_BYTES,
} from "../limits.js";
import type { DexCompilerMarkerHit } from "./dex.js";
import type { ElfInfo } from "./elf.js";

export interface ObfuscationCatalog {
  schema: string;
  version: string;
  framework_class_prefixes: string[];
  classloader_types: string[];
  thresholds: {
    short_class_name_max_ascii: number;
    r8_obfuscated_class_ratio: number;
    hardened_obfuscated_class_ratio: number;
    shortened_res_ratio: number;
    high_entropy_asset: number;
    high_entropy_asset_min_bytes: number;
    elf_exec_entropy: number;
    elf_exec_entropy_min_bytes: number;
    elf_section_entropy: number;
    tiny_native_stub_bytes: number;
  };
  commercial_markers: Array<{ id: string; name: string; needles: string[]; category: string }>;
  packer_application_stubs: Array<{ id: string; name: string; class_names: string[]; category: string }>;
  rasp_markers: string[];
  short_hex_native_lib_pattern: string;
  shortened_res_pattern: string;
  excluded_asset_extensions: string[];
  packer_elf_markers: string[];
}

export interface DetectedTool {
  id: string;
  name: string;
  category: string;
  confidence: DetectionConfidence;
  evidence: string[];
}

export interface ClassObfuscationMetrics {
  totalClasses: number;
  appClasses: number;
  shortObfuscatedClasses: number;
  obfuscatedClassRatio: number;
  nonAsciiClassNames: number;
  classloaderSignals: string[];
  parsed: boolean;
}

export interface ResourceObfuscationMetrics {
  resTotalEntries: number;
  shortenedResEntries: number;
  shortenedResRatio: number;
  flattenedRDirectory: boolean;
  aapt2ResShortening: boolean;
}

export interface NativeLibHardening {
  path: string;
  size: number;
  sectionless: boolean;
  shortHexName: boolean;
  tinyStub: boolean;
  jniOnLoadOnly: boolean;
  execEntropy: number | null;
  textEntropy: number | null;
  maxLoadSegmentEntropy: number | null;
  maxNoteOrNonLoadEntropy: number | null;
  hasRwxLoadSegment: boolean;
  suspectedEncryptedOrPacked: boolean;
  packerMarkers: string[];
  encryptionEvidence: string[];
  raspSignals: string[];
  superpackCarrier: boolean;
}

export interface OpaqueAssetHit {
  path: string;
  size: number;
  entropy: number;
}

export interface ObfuscationReport {
  classification: ObfuscationClassification;
  classificationConfidence: DetectionConfidence;
  detectedTools: DetectedTool[];
  compilerMarkers: DexCompilerMarkerHit[];
  classMetrics: ClassObfuscationMetrics;
  resourceMetrics: ResourceObfuscationMetrics;
  applicationName: string | null;
  applicationStubHits: DetectedTool[];
  shortApplicationName: boolean;
  nativeLibs: NativeLibHardening[];
  sectionlessElfPaths: string[];
  shortHexNativeLibs: string[];
  tinyStubNativeLibs: string[];
  jniOnLoadOnlyLibs: string[];
  raspSignals: string[];
  highEntropyOpaqueAssets: OpaqueAssetHit[];
  encryptedNativeLibs: string[];
  rwxNativeLibs: string[];
  limitations: Array<{ code: string; message: string; layers: Array<"zip" | "manifest" | "dex" | "elf" | "containers"> }>;
}

export interface DexScanInput {
  name: string;
  role: "root" | "asset";
  markers: DexCompilerMarkerHit[];
  classDescriptors: string[] | null;
  typeDescriptors: string[] | null;
  parseError: string | null;
}

export interface ElfScanInput {
  path: string;
  size: number;
  elf: ElfInfo | null;
  parseError: string | null;
}

export interface AssetScanInput {
  path: string;
  size: number;
  bytes: Buffer | null;
  skipReason: string | null;
}

export function loadObfuscationCatalog(root: string): ObfuscationCatalog {
  const path = join(root, "policies", "detectors", "obfuscation-hardening.json");
  const raw = JSON.parse(readFileSync(path, "utf8")) as ObfuscationCatalog;
  if (!raw || !Array.isArray(raw.framework_class_prefixes) || !raw.thresholds) {
    throw new Error("invalid obfuscation detector catalog");
  }
  return raw;
}

function basename(name: string): string {
  const parts = name.split("/");
  return parts[parts.length - 1] ?? name;
}

function isAscii(text: string): boolean {
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

function stripDescriptor(descriptor: string): string {
  let d = descriptor;
  while (d.startsWith("[")) {
    d = d.slice(1);
  }
  if (d.startsWith("L") && d.endsWith(";")) {
    return d.slice(1, -1);
  }
  return d;
}

function simpleName(descriptor: string): string {
  const inner = stripDescriptor(descriptor);
  const slash = inner.lastIndexOf("/");
  const leaf = slash === -1 ? inner : inner.slice(slash + 1);
  const dollar = leaf.lastIndexOf("$");
  return dollar === -1 ? leaf : leaf.slice(dollar + 1);
}

function leafPackageSegment(descriptor: string): string | null {
  const inner = stripDescriptor(descriptor);
  const slash = inner.lastIndexOf("/");
  if (slash <= 0) {
    return null;
  }
  const pkg = inner.slice(0, slash);
  const prev = pkg.lastIndexOf("/");
  return prev === -1 ? pkg : pkg.slice(prev + 1);
}

function isFrameworkClass(descriptor: string, prefixes: string[]): boolean {
  const normalized = descriptor.startsWith("L") ? descriptor : `L${stripDescriptor(descriptor)};`;
  return prefixes.some((prefix) => normalized.startsWith(prefix));
}

function isShortAsciiName(name: string, maxLen: number): boolean {
  return name.length >= 1 && name.length <= maxLen && isAscii(name);
}

export function computeClassObfuscation(
  catalog: ObfuscationCatalog,
  classDescriptors: string[],
  typeDescriptors: string[],
): ClassObfuscationMetrics {
  const uniqueClasses = [...new Set(classDescriptors.filter((d) => d.length > 0))];
  let appClasses = 0;
  let shortObfuscated = 0;
  let nonAscii = 0;
  for (const descriptor of uniqueClasses) {
    if (!isAscii(descriptor)) {
      nonAscii += 1;
    }
    if (isFrameworkClass(descriptor, catalog.framework_class_prefixes)) {
      continue;
    }
    appClasses += 1;
    const simple = simpleName(descriptor);
    const leafPkg = leafPackageSegment(descriptor);
    const maxLen = catalog.thresholds.short_class_name_max_ascii;
    if (isShortAsciiName(simple, maxLen) || (leafPkg !== null && isShortAsciiName(leafPkg, maxLen))) {
      shortObfuscated += 1;
    }
  }
  const classloaderSignals = catalog.classloader_types.filter((t) => typeDescriptors.includes(t));
  return {
    totalClasses: uniqueClasses.length,
    appClasses,
    shortObfuscatedClasses: shortObfuscated,
    obfuscatedClassRatio: appClasses === 0 ? 0 : shortObfuscated / appClasses,
    nonAsciiClassNames: nonAscii,
    classloaderSignals,
    parsed: true,
  };
}

export function computeResourceObfuscation(catalog: ObfuscationCatalog, zipNames: string[]): ResourceObfuscationMetrics {
  const resEntries = zipNames.filter((n) => (n.startsWith("res/") || n.startsWith("r/")) && !n.endsWith("/"));
  const shortenedRe = new RegExp(catalog.shortened_res_pattern);
  let shortened = 0;
  let flattened = false;
  let aapt2 = false;
  for (const name of resEntries) {
    if (name.startsWith("r/")) {
      flattened = true;
      shortened += 1;
      continue;
    }
    if (shortenedRe.test(name)) {
      shortened += 1;
      aapt2 = true;
    }
  }
  return {
    resTotalEntries: resEntries.length,
    shortenedResEntries: shortened,
    shortenedResRatio: resEntries.length === 0 ? 0 : shortened / resEntries.length,
    flattenedRDirectory: flattened,
    aapt2ResShortening: aapt2 && !flattened,
  };
}

function normalizeAppClass(name: string): string {
  if (name.startsWith(".")) {
    return name.slice(1);
  }
  if (name.startsWith("L") && name.endsWith(";")) {
    return stripDescriptor(name).replace(/\//g, ".");
  }
  return name.replace(/\//g, ".");
}

function applicationSimpleName(name: string): string {
  const normalized = normalizeAppClass(name);
  const dot = normalized.lastIndexOf(".");
  return dot === -1 ? normalized : normalized.slice(dot + 1);
}

export function matchApplicationStub(
  catalog: ObfuscationCatalog,
  applicationName: string | null,
): { hits: DetectedTool[]; shortName: boolean } {
  if (!applicationName) {
    return { hits: [], shortName: false };
  }
  const normalized = normalizeAppClass(applicationName);
  const hits: DetectedTool[] = [];
  for (const stub of catalog.packer_application_stubs) {
    if (stub.class_names.includes(normalized) || stub.class_names.includes(applicationName)) {
      hits.push({
        id: stub.id,
        name: stub.name,
        category: stub.category,
        confidence: "high",
        evidence: [`manifest.application.name=${applicationName}`],
      });
    }
  }
  const simple = applicationSimpleName(applicationName);
  const shortName = isShortAsciiName(simple, catalog.thresholds.short_class_name_max_ascii);
  return { hits, shortName };
}

function hasKnownAssetMagic(buf: Buffer): boolean {
  if (buf.length >= 8 && buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47) return true;
  if (buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) return true;
  if (buf.length >= 12 && buf.subarray(0, 4).toString("ascii") === "RIFF" && buf.subarray(8, 12).toString("ascii") === "WEBP") {
    return true;
  }
  if (buf.length >= 8 && buf.subarray(4, 8).toString("ascii") === "ftyp") return true;
  if (buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "OggS") return true;
  if (buf.length >= 3 && buf.subarray(0, 3).toString("ascii") === "ID3") return true;
  if (buf.length >= 4 && buf[0] === 0x00 && buf[1] === 0x01 && buf[2] === 0x00 && buf[3] === 0x00) return true;
  if (buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "OTTO") return true;
  if (buf.length >= 4 && buf.subarray(0, 4).toString("ascii") === "true") return true;
  if (buf.length >= 2 && buf[0] === 0x50 && buf[1] === 0x4b) return true;
  if (buf.length >= 2 && buf[0] === 0x1f && buf[1] === 0x8b) return true;
  if (buf.length >= 6 && buf[0] === 0xfd && buf[1] === 0x37 && buf[2] === 0x7a && buf[3] === 0x58 && buf[4] === 0x5a && buf[5] === 0x00) {
    return true;
  }
  if (buf.length >= 4 && buf[0] === 0x28 && buf[1] === 0xb5 && buf[2] === 0x2f && buf[3] === 0xfd) return true;
  if (buf.length >= 8 && buf.subarray(0, 4).toString("binary").startsWith("dex\n")) return true;
  if (buf.length >= 4 && buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return true;
  if (buf.length >= 2 && buf[0] === 0x78 && (buf[1] === 0x01 || buf[1] === 0x9c || buf[1] === 0xda)) return true;
  if (buf.length >= 3 && buf[0] === 0x42 && buf[1] === 0x5a && buf[2] === 0x68) return true;
  return false;
}

function isStandardCompressedBrowserAsset(path: string, bytes: Buffer | null): boolean {
  const lower = path.toLowerCase();
  if (lower.endsWith(".pak") || lower.endsWith(".dat")) {
    return true;
  }
  if (!lower.endsWith(".bin") || bytes === null) {
    return false;
  }
  return hasKnownAssetMagic(bytes);
}

function excludedAssetName(path: string, catalog: ObfuscationCatalog): boolean {
  const lower = path.toLowerCase();
  if (lower.includes(".spk.")) {
    return true;
  }
  return catalog.excluded_asset_extensions.some((ext) => lower.endsWith(ext));
}

export function scanOpaqueAsset(catalog: ObfuscationCatalog, asset: AssetScanInput): OpaqueAssetHit | null {
  if (!asset.path.startsWith("assets/") || asset.path.endsWith("/")) {
    return null;
  }
  if (excludedAssetName(asset.path, catalog) || isStandardCompressedBrowserAsset(asset.path, asset.bytes)) {
    return null;
  }
  if (asset.bytes === null) {
    return null;
  }
  if (asset.size < (catalog.thresholds.high_entropy_asset_min_bytes ?? HIGH_ENTROPY_ASSET_MIN_BYTES)) {
    return null;
  }
  if (asset.size > MAX_ASSET_ENTROPY_BYTES) {
    return null;
  }
  if (hasKnownAssetMagic(asset.bytes)) {
    return null;
  }
  const entropy = shannonEntropyBuffer(asset.bytes);
  if (entropy >= (catalog.thresholds.high_entropy_asset ?? HIGH_ENTROPY_ASSET_THRESHOLD)) {
    return { path: asset.path, size: asset.size, entropy: Math.round(entropy * 10000) / 10000 };
  }
  return null;
}

function raspHitsForLib(catalog: ObfuscationCatalog, path: string, elf: ElfInfo | null): string[] {
  const hits: string[] = [];
  const pathLower = path.toLowerCase();
  const baseLower = basename(path).toLowerCase();
  for (const marker of catalog.rasp_markers) {
    const needle = marker.toLowerCase();
    if (pathLower.includes(needle) || baseLower.includes(needle)) {
      hits.push(marker);
      continue;
    }
    if (!elf) {
      continue;
    }
    let matched = false;
    for (const needed of elf.dt_needed) {
      if (needed.toLowerCase().includes(needle)) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      for (const exp of elf.defined_exports) {
        if (exp.toLowerCase().includes(needle)) {
          matched = true;
          break;
        }
      }
    }
    if (matched) {
      hits.push(marker);
    }
  }
  return hits;
}

function isSuperpackCarrier(path: string, elf: ElfInfo | null): boolean {
  const base = basename(path);
  if (base === "libsuperpack.so") {
    return true;
  }
  const markers = elf?.superpack_markers ?? [];
  if (markers.length > 0) {
    return true;
  }
  if (
    elf &&
    (elf.defined_exports.includes("_superpack_archive_start") ||
      elf.defined_exports.includes("_superpack_archive_end") ||
      elf.defined_exports.includes("_superpack_archive_size"))
  ) {
    return true;
  }
  return /^lib\/[^/]+\/libs\.so$/.test(path) && markers.length > 0;
}

export function analyzeNativeLib(
  catalog: ObfuscationCatalog,
  input: ElfScanInput,
): NativeLibHardening {
  const base = basename(input.path);
  const shortHex = new RegExp(catalog.short_hex_native_lib_pattern).test(base);
  const tinyStub = input.size < (catalog.thresholds.tiny_native_stub_bytes ?? TINY_NATIVE_STUB_BYTES);
  const elf = input.elf;
  const sectionless = elf ? elf.e_shnum === 0 || !elf.section_headers_present || !elf.shstrtab_present || !elf.has_text : false;
  const jniOnLoadOnly = Boolean(elf && elf.jni_onload && elf.java_exports_defined.length === 0);
  const superpackCarrier = isSuperpackCarrier(input.path, elf);
  let suspected = Boolean(elf?.suspected_encrypted_or_packed);
  if (superpackCarrier && elf && elf.packer_markers.length === 0 && !elf.has_rwx_load_segment) {
    suspected = false;
  }
  return {
    path: input.path,
    size: input.size,
    sectionless,
    shortHexName: shortHex,
    tinyStub,
    jniOnLoadOnly,
    execEntropy: elf?.exec_entropy ?? null,
    textEntropy: elf?.text_entropy ?? null,
    maxLoadSegmentEntropy: elf?.max_load_segment_entropy ?? null,
    maxNoteOrNonLoadEntropy: elf?.max_note_or_non_load_entropy ?? null,
    hasRwxLoadSegment: elf?.has_rwx_load_segment ?? false,
    suspectedEncryptedOrPacked: suspected,
    packerMarkers: elf?.packer_markers ?? [],
    encryptionEvidence: superpackCarrier ? [] : (elf?.encryption_evidence ?? []),
    raspSignals: raspHitsForLib(catalog, input.path, elf),
    superpackCarrier,
  };
}

function addTool(tools: DetectedTool[], tool: DetectedTool): void {
  const existing = tools.find((t) => t.id === tool.id);
  if (!existing) {
    tools.push(tool);
    return;
  }
  for (const item of tool.evidence) {
    if (!existing.evidence.includes(item)) {
      existing.evidence.push(item);
    }
  }
  const rank = { high: 3, medium: 2, low: 1 };
  if (rank[tool.confidence] > rank[existing.confidence]) {
    existing.confidence = tool.confidence;
  }
}

export function detectObfuscation(
  catalog: ObfuscationCatalog,
  input: {
    zipNames: string[];
    applicationName: string | null;
    dexFiles: DexScanInput[];
    elfFiles: ElfScanInput[];
    assets: AssetScanInput[];
  },
): ObfuscationReport {
  const limitations: ObfuscationReport["limitations"] = [];
  const compilerMarkers: DexCompilerMarkerHit[] = [];
  const allClasses: string[] = [];
  const allTypes: string[] = [];
  let parsedDex = 0;
  let failedDex = 0;
  for (const dex of input.dexFiles) {
    for (const marker of dex.markers) {
      compilerMarkers.push(marker);
    }
    if (dex.classDescriptors && dex.typeDescriptors) {
      parsedDex += 1;
      for (const descriptor of dex.classDescriptors) {
        allClasses.push(descriptor);
      }
      for (const descriptor of dex.typeDescriptors) {
        allTypes.push(descriptor);
      }
    } else {
      failedDex += 1;
    }
  }
  const classMetrics =
    parsedDex > 0
      ? computeClassObfuscation(catalog, allClasses, allTypes)
      : {
          totalClasses: 0,
          appClasses: 0,
          shortObfuscatedClasses: 0,
          obfuscatedClassRatio: 0,
          nonAsciiClassNames: 0,
          classloaderSignals: [],
          parsed: false,
        };
  if (failedDex > 0) {
    limitations.push({
      code: "OBFUSCATION_DEX_TABLES_UNPARSED",
      message:
        "One or more DEX files did not yield string_ids, type_ids, and class_defs tables. Class-name obfuscation metrics cover only successfully parsed DEX files.",
      layers: ["dex"],
    });
  }
  if (input.dexFiles.length === 0) {
    limitations.push({
      code: "OBFUSCATION_NO_DEX",
      message: "No DEX files were present, so compiler markers and class-name ratios were not measured.",
      layers: ["dex"],
    });
  }

  const resourceMetrics = computeResourceObfuscation(catalog, input.zipNames);
  const stub = matchApplicationStub(catalog, input.applicationName);
  if (input.applicationName === null) {
    limitations.push({
      code: "OBFUSCATION_APPLICATION_NAME_ABSENT",
      message: "AndroidManifest.xml did not yield a parseable application android:name value.",
      layers: ["manifest"],
    });
  }

  const nativeLibs = input.elfFiles.map((elf) => analyzeNativeLib(catalog, elf));
  const sectionlessElfPaths = nativeLibs.filter((n) => n.sectionless).map((n) => n.path);
  const classifyingNativeLibs = nativeLibs.filter((n) => !n.superpackCarrier);
  const shortHexNativeLibs = nativeLibs.filter((n) => n.shortHexName).map((n) => n.path);
  const tinyStubNativeLibs = nativeLibs.filter((n) => n.tinyStub).map((n) => n.path);
  const jniOnLoadOnlyLibs = nativeLibs.filter((n) => n.jniOnLoadOnly).map((n) => n.path);
  const raspSignals = [...new Set(nativeLibs.flatMap((n) => n.raspSignals))];
  const encryptedNativeLibs = classifyingNativeLibs.filter((n) => n.suspectedEncryptedOrPacked).map((n) => n.path);
  const rwxNativeLibs = classifyingNativeLibs.filter((n) => n.hasRwxLoadSegment).map((n) => n.path);

  const highEntropyOpaqueAssets: OpaqueAssetHit[] = [];
  for (const asset of input.assets) {
    if (asset.size > MAX_ASSET_ENTROPY_BYTES) {
      limitations.push({
        code: "OBFUSCATION_ASSET_ENTROPY_SKIPPED",
        message: `${asset.path} exceeds the asset entropy scan size limit and was not scored.`,
        layers: ["zip"],
      });
      continue;
    }
    const hit = scanOpaqueAsset(catalog, asset);
    if (hit) {
      highEntropyOpaqueAssets.push(hit);
    }
  }

  const detectedTools: DetectedTool[] = [];
  const markerKinds = new Set(compilerMarkers.map((m) => m.kind));
  if (markerKinds.has("r8")) {
    const r8 = compilerMarkers.filter((m) => m.kind === "r8");
    addTool(detectedTools, {
      id: "r8",
      name: "R8",
      category: "compiler",
      confidence: "high",
      evidence: r8.map((m) => m.raw),
    });
  }
  if (markerKinds.has("d8")) {
    const d8 = compilerMarkers.filter((m) => m.kind === "d8");
    addTool(detectedTools, {
      id: "d8",
      name: "D8",
      category: "compiler",
      confidence: "high",
      evidence: d8.map((m) => m.raw),
    });
  }
  if (markerKinds.has("proguard")) {
    addTool(detectedTools, {
      id: "proguard",
      name: "ProGuard",
      category: "compiler",
      confidence: "medium",
      evidence: compilerMarkers.filter((m) => m.kind === "proguard").map((m) => m.raw),
    });
  }
  if (markerKinds.has("redex")) {
    addTool(detectedTools, {
      id: "redex",
      name: "Redex",
      category: "compiler",
      confidence: "medium",
      evidence: compilerMarkers.filter((m) => m.kind === "redex").map((m) => m.raw),
    });
  }

  const commercialHaystack = compilerMarkers.filter((m) => m.kind === "commercial");
  for (const commercial of catalog.commercial_markers) {
    const hits = commercialHaystack.filter((m) => commercial.needles.includes(m.marker) || commercial.needles.some((n) => m.raw.includes(n)));
    if (hits.length > 0) {
      addTool(detectedTools, {
        id: commercial.id,
        name: commercial.name,
        category: commercial.category,
        confidence: "high",
        evidence: hits.map((h) => h.raw),
      });
    }
  }
  for (const hit of stub.hits) {
    addTool(detectedTools, hit);
  }

  if (classMetrics.parsed && classMetrics.obfuscatedClassRatio >= catalog.thresholds.r8_obfuscated_class_ratio && classMetrics.appClasses > 0) {
    addTool(detectedTools, {
      id: "class_name_obfuscation",
      name: "Short class-name obfuscation",
      category: "name_obfuscation",
      confidence: markerKinds.has("r8") || markerKinds.has("proguard") ? "high" : "medium",
      evidence: [
        `appClasses=${classMetrics.appClasses}`,
        `shortObfuscatedClasses=${classMetrics.shortObfuscatedClasses}`,
        `obfuscatedClassRatio=${classMetrics.obfuscatedClassRatio.toFixed(4)}`,
      ],
    });
  }
  if (classMetrics.nonAsciiClassNames > 0) {
    addTool(detectedTools, {
      id: "unicode_class_names",
      name: "Non-ASCII class names",
      category: "name_obfuscation",
      confidence: "medium",
      evidence: [`nonAsciiClassNames=${classMetrics.nonAsciiClassNames}`],
    });
  }
  if (resourceMetrics.flattenedRDirectory) {
    addTool(detectedTools, {
      id: "resource_r_flattening",
      name: "Flattened r/ resources",
      category: "resource_obfuscation",
      confidence: "medium",
      evidence: [`shortenedResEntries=${resourceMetrics.shortenedResEntries}`, "zip prefix r/"],
    });
  } else if (resourceMetrics.aapt2ResShortening && resourceMetrics.shortenedResRatio >= catalog.thresholds.shortened_res_ratio) {
    addTool(detectedTools, {
      id: "resource_aapt2_shortening",
      name: "Short res/ paths",
      category: "resource_obfuscation",
      confidence: markerKinds.has("r8") ? "high" : "medium",
      evidence: [
        `shortenedResEntries=${resourceMetrics.shortenedResEntries}`,
        `shortenedResRatio=${resourceMetrics.shortenedResRatio.toFixed(4)}`,
      ],
    });
  }
  if (sectionlessElfPaths.length > 0) {
    addTool(detectedTools, {
      id: "sectionless_elf",
      name: "Sectionless ELF",
      category: "native_hardening",
      confidence: "high",
      evidence: sectionlessElfPaths.map((p) => `${p}: e_shnum=0 or missing named sections`),
    });
  }
  if (shortHexNativeLibs.length > 0) {
    addTool(detectedTools, {
      id: "short_hex_native_libs",
      name: "Short hex native library names",
      category: "native_hardening",
      confidence: "medium",
      evidence: shortHexNativeLibs,
    });
  }
  if (raspSignals.length > 0) {
    addTool(detectedTools, {
      id: "rasp_markers",
      name: "RASP or anti-tamper markers",
      category: "rasp",
      confidence: "medium",
      evidence: raspSignals,
    });
  }
  if (highEntropyOpaqueAssets.length > 0) {
    addTool(detectedTools, {
      id: "high_entropy_opaque_assets",
      name: "High-entropy opaque assets",
      category: "encrypted_payload",
      confidence: "medium",
      evidence: highEntropyOpaqueAssets.map((a) => `${a.path} entropy=${a.entropy} size=${a.size}`),
    });
  }
  if (encryptedNativeLibs.length > 0) {
    addTool(detectedTools, {
      id: "encrypted_or_packed_native",
      name: "High-entropy or packed native code",
      category: "native_hardening",
      confidence: "medium",
      evidence: nativeLibs
        .filter((n) => n.suspectedEncryptedOrPacked)
        .map(
          (n) =>
            `${n.path} execEntropy=${n.execEntropy} textEntropy=${n.textEntropy} packerMarkers=${n.packerMarkers.join(",") || "none"}`,
        ),
    });
  }
  if (rwxNativeLibs.length > 0) {
    addTool(detectedTools, {
      id: "rwx_load_segment",
      name: "RWX PT_LOAD segment",
      category: "native_hardening",
      confidence: "high",
      evidence: rwxNativeLibs.map((p) => `${p}: PT_LOAD PF_R|PF_W|PF_X`),
    });
  }
  if (stub.shortName && input.applicationName) {
    addTool(detectedTools, {
      id: "short_application_name",
      name: "Short Application class name",
      category: "name_obfuscation",
      confidence: "low",
      evidence: [`manifest.application.name=${input.applicationName}`],
    });
  }
  if (classMetrics.classloaderSignals.length > 0) {
    addTool(detectedTools, {
      id: "dynamic_classloader",
      name: "Dynamic DEX class loader types",
      category: "dynamic_loading",
      confidence: "medium",
      evidence: classMetrics.classloaderSignals,
    });
  }

  const hasPackerStub = stub.hits.length > 0;
  const hasCommercial = detectedTools.some((t) => t.category === "commercial_obfuscator" || t.category === "commercial_protector" || t.category === "packer");
  const classifyingSectionless = classifyingNativeLibs.filter((n) => n.sectionless).map((n) => n.path);
  const classifyingShortHex = classifyingNativeLibs.filter((n) => n.shortHexName).map((n) => n.path);
  const classifyingRasp = [...new Set(classifyingNativeLibs.flatMap((n) => n.raspSignals))];
  const hasEncryptedDexSignals = highEntropyOpaqueAssets.length > 0 && (hasPackerStub || classMetrics.classloaderSignals.length > 0);
  const hardenedNative =
    classifyingSectionless.length > 0 ||
    classifyingShortHex.length > 0 ||
    classifyingRasp.length > 0 ||
    encryptedNativeLibs.length > 0 ||
    rwxNativeLibs.length > 0;
  const hasR8 = markerKinds.has("r8") || markerKinds.has("proguard");
  const standardR8Shape =
    hasR8 &&
    (resourceMetrics.shortenedResRatio >= catalog.thresholds.shortened_res_ratio ||
      (classMetrics.parsed && classMetrics.obfuscatedClassRatio >= catalog.thresholds.r8_obfuscated_class_ratio));

  let classification: ObfuscationClassification = "unknown";
  let classificationConfidence: DetectionConfidence = "low";

  if (
    hasPackerStub ||
    hasEncryptedDexSignals ||
    (hasCommercial && (highEntropyOpaqueAssets.length > 0 || encryptedNativeLibs.length > 0 || classMetrics.classloaderSignals.length > 0))
  ) {
    classification = "packed_or_encrypted_dex";
    classificationConfidence = hasPackerStub || hasCommercial ? "high" : "medium";
  } else if (
    hasCommercial ||
    classMetrics.nonAsciiClassNames > 0 ||
    (hardenedNative && (highEntropyOpaqueAssets.length > 0 || classifyingSectionless.length > 0 || rwxNativeLibs.length > 0 || encryptedNativeLibs.length > 0))
  ) {
    classification = "hardened_or_commercial_obfuscator";
    classificationConfidence = hasCommercial ? "high" : "medium";
  } else if (standardR8Shape || (hasR8 && classMetrics.parsed)) {
    classification = "r8_proguard_standard";
    classificationConfidence = markerKinds.has("r8") ? "high" : "medium";
  } else if (
    classMetrics.parsed &&
    failedDex === 0 &&
    !hasR8 &&
    classMetrics.obfuscatedClassRatio < catalog.thresholds.r8_obfuscated_class_ratio &&
    classMetrics.nonAsciiClassNames === 0 &&
    !hardenedNative &&
    highEntropyOpaqueAssets.length === 0 &&
    !resourceMetrics.flattenedRDirectory
  ) {
    classification = "none_or_d8";
    classificationConfidence = markerKinds.has("d8") ? "high" : "medium";
  } else if (!classMetrics.parsed && !hasR8 && !hardenedNative && highEntropyOpaqueAssets.length === 0 && !hasCommercial) {
    classification = "unknown";
    classificationConfidence = "low";
  }

  limitations.push({
    code: "OBFUSCATION_STATIC_ONLY",
    message:
      "Obfuscation and hardening labels are derived from static ZIP, manifest, DEX, ELF, and asset measurements. Runtime unpacking, decrypted payloads, and vendor identity without a vendor-specific marker are not proven.",
    layers: ["zip", "manifest", "dex", "elf"],
  });
  if (!hasCommercial && (classification === "hardened_or_commercial_obfuscator" || classification === "packed_or_encrypted_dex")) {
    limitations.push({
      code: "OBFUSCATION_VENDOR_UNATTRIBUTED",
      message:
        "Hardening or packing signals were measured, but no vendor-specific DexGuard, packer stub, or commercial protector string was present. The report does not assign a vendor name.",
      layers: ["dex", "manifest", "elf", "zip"],
    });
  }
  if (encryptedNativeLibs.length > 0) {
    limitations.push({
      code: "OBFUSCATION_NATIVE_ENTROPY_NOT_PROOF",
      message:
        "Executable-segment or .text entropy at or above 7.4 bits/byte, a high-entropy PT_NOTE or non-PT_LOAD payload, a high-entropy non-standard section, or a UPX marker is recorded as suspectedEncryptedOrPacked. Entropy alone does not prove a specific packer.",
      layers: ["elf"],
    });
  }

  return {
    classification,
    classificationConfidence,
    detectedTools,
    compilerMarkers,
    classMetrics,
    resourceMetrics,
    applicationName: input.applicationName,
    applicationStubHits: stub.hits,
    shortApplicationName: stub.shortName,
    nativeLibs,
    sectionlessElfPaths,
    shortHexNativeLibs,
    tinyStubNativeLibs,
    jniOnLoadOnlyLibs,
    raspSignals,
    highEntropyOpaqueAssets,
    encryptedNativeLibs,
    rwxNativeLibs,
    limitations,
  };
}
