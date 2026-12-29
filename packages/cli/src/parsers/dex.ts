import { DEX_INDEX_CEILING, MAX_DEX_STRING_BYTES, MAX_DEX_STRING_SCAN } from "../limits.js";
import { u32le, type ByteSource } from "../io.js";

export interface DexHeader {
  magic: string;
  version: string;
  file_size: number;
  header_size: number;
  endian_tag: number;
  string_ids: number;
  string_ids_off: number;
  type_ids: number;
  type_ids_off: number;
  proto_ids: number;
  field_ids: number;
  method_ids: number;
  class_defs: number;
  class_defs_off: number;
  string_ids_headroom: number | null;
  type_ids_headroom: number;
  proto_ids_headroom: number;
  field_ids_headroom: number;
  method_ids_headroom: number;
}

export interface DexStructure {
  header: DexHeader;
  strings: string[];
  type_descriptors: string[];
  class_descriptors: string[];
  strings_truncated: boolean;
}

export interface DexCompilerMarkerHit {
  kind: "r8" | "d8" | "proguard" | "redex" | "commercial";
  marker: string;
  raw: string;
  version: string | null;
  min_api: string | null;
  compilation_mode: string | null;
}

export class DexError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DexError";
  }
}

export function isRootDexName(name: string): boolean {
  return /^classes(\d+)?\.dex$/.test(name);
}

export function isAssetDexName(name: string): boolean {
  return name.endsWith(".dex") && !isRootDexName(name);
}

const SIXTEEN_BIT_ID_FIELDS = ["type_ids", "proto_ids", "field_ids", "method_ids"] as const;

export function parseDexHeader(source: ByteSource): DexHeader {
  if (source.size < 112) {
    throw new DexError("DEX file smaller than header");
  }
  const header = source.read(0, 112);
  const magic = header.subarray(0, 8).toString("binary");
  if (!magic.startsWith("dex\n") || magic.charCodeAt(7) !== 0) {
    throw new DexError("DEX magic mismatch");
  }
  const version = magic.slice(4, 7);
  const endian = u32le(header, 40);
  if (endian !== 0x12345678) {
    throw new DexError("unsupported DEX endian tag");
  }
  const headerSize = u32le(header, 36);
  if (headerSize < 112) {
    throw new DexError("DEX header_size too small");
  }
  const stringIds = u32le(header, 56);
  const typeIds = u32le(header, 64);
  const protoIds = u32le(header, 72);
  const fieldIds = u32le(header, 80);
  const methodIds = u32le(header, 88);
  const classDefs = u32le(header, 96);
  const sixteenBitCounts: Record<(typeof SIXTEEN_BIT_ID_FIELDS)[number], number> = {
    type_ids: typeIds,
    proto_ids: protoIds,
    field_ids: fieldIds,
    method_ids: methodIds,
  };
  for (const label of SIXTEEN_BIT_ID_FIELDS) {
    const count = sixteenBitCounts[label];
    if (count > DEX_INDEX_CEILING) {
      throw new DexError(`${label} exceeds 16-bit ceiling of ${DEX_INDEX_CEILING}`);
    }
  }
  return {
    magic: magic.replace("\0", "\\0"),
    version,
    file_size: u32le(header, 32),
    header_size: headerSize,
    endian_tag: endian,
    string_ids: stringIds,
    string_ids_off: u32le(header, 60),
    type_ids: typeIds,
    type_ids_off: u32le(header, 68),
    proto_ids: protoIds,
    field_ids: fieldIds,
    method_ids: methodIds,
    class_defs: classDefs,
    class_defs_off: u32le(header, 100),
    string_ids_headroom: stringIds <= DEX_INDEX_CEILING ? DEX_INDEX_CEILING - stringIds : null,
    type_ids_headroom: DEX_INDEX_CEILING - typeIds,
    proto_ids_headroom: DEX_INDEX_CEILING - protoIds,
    field_ids_headroom: DEX_INDEX_CEILING - fieldIds,
    method_ids_headroom: DEX_INDEX_CEILING - methodIds,
  };
}

export function maxDexIndex(header: DexHeader): number {
  return Math.max(header.type_ids, header.proto_ids, header.field_ids, header.method_ids);
}

function readUleb128(source: ByteSource, offset: number): { value: number; next: number } {
  let result = 0;
  let shift = 0;
  let cursor = offset;
  for (let i = 0; i < 5; i++) {
    if (cursor >= source.size) {
      throw new DexError("truncated uleb128");
    }
    const b = source.read(cursor, 1)[0] ?? 0;
    cursor += 1;
    result |= (b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      return { value: result >>> 0, next: cursor };
    }
    shift += 7;
  }
  throw new DexError("uleb128 too long");
}

function decodeMutf8(bytes: Buffer): string {
  let out = "";
  let i = 0;
  while (i < bytes.length) {
    const a = bytes[i] ?? 0;
    if (a === 0) {
      break;
    }
    if (a < 0x80) {
      out += String.fromCharCode(a);
      i += 1;
      continue;
    }
    if ((a & 0xe0) === 0xc0) {
      const b = bytes[i + 1] ?? 0;
      const code = ((a & 0x1f) << 6) | (b & 0x3f);
      out += String.fromCharCode(code === 0 ? 0 : code);
      i += 2;
      continue;
    }
    if ((a & 0xf0) === 0xe0) {
      const b = bytes[i + 1] ?? 0;
      const c = bytes[i + 2] ?? 0;
      const code = ((a & 0x0f) << 12) | ((b & 0x3f) << 6) | (c & 0x3f);
      if (code >= 0xd800 && code <= 0xdbff && i + 5 < bytes.length) {
        const d = bytes[i + 3] ?? 0;
        const e = bytes[i + 4] ?? 0;
        const f = bytes[i + 5] ?? 0;
        if ((d & 0xf0) === 0xe0) {
          const low = ((d & 0x0f) << 12) | ((e & 0x3f) << 6) | (f & 0x3f);
          if (low >= 0xdc00 && low <= 0xdfff) {
            const cp = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
            out += String.fromCodePoint(cp);
            i += 6;
            continue;
          }
        }
      }
      out += String.fromCharCode(code);
      i += 3;
      continue;
    }
    out += "\uFFFD";
    i += 1;
  }
  return out;
}

function readDexString(source: ByteSource, dataOff: number): string {
  if (dataOff < 0 || dataOff >= source.size) {
    throw new DexError("string data offset out of range");
  }
  const len = readUleb128(source, dataOff);
  let end = len.next;
  const maxEnd = Math.min(source.size, len.next + MAX_DEX_STRING_BYTES);
  while (end < maxEnd) {
    if ((source.read(end, 1)[0] ?? 0) === 0) {
      break;
    }
    end += 1;
  }
  if (end >= source.size) {
    throw new DexError("unterminated DEX string");
  }
  return decodeMutf8(source.read(len.next, end - len.next));
}

export function parseDexStructure(source: ByteSource): DexStructure {
  const header = parseDexHeader(source);
  if (header.file_size > source.size) {
    throw new DexError("DEX file_size exceeds buffer");
  }
  if (header.string_ids > MAX_DEX_STRING_SCAN) {
    throw new DexError("DEX string_ids exceeds scan limit");
  }
  if (header.string_ids > 0) {
    if (header.string_ids_off < 112 || header.string_ids_off + header.string_ids * 4 > source.size) {
      throw new DexError("DEX string_ids table out of range");
    }
  }
  if (header.type_ids > 0) {
    if (header.type_ids_off < 112 || header.type_ids_off + header.type_ids * 4 > source.size) {
      throw new DexError("DEX type_ids table out of range");
    }
  }
  if (header.class_defs > 0) {
    if (header.class_defs_off < 112 || header.class_defs_off + header.class_defs * 32 > source.size) {
      throw new DexError("DEX class_defs table out of range");
    }
  }

  const strings: string[] = [];
  let stringsTruncated = false;
  for (let i = 0; i < header.string_ids; i++) {
    const dataOff = u32le(source.read(header.string_ids_off + i * 4, 4), 0);
    try {
      strings.push(readDexString(source, dataOff));
    } catch {
      strings.push("");
      stringsTruncated = true;
    }
  }

  const typeDescriptors: string[] = [];
  for (let i = 0; i < header.type_ids; i++) {
    const descriptorIdx = u32le(source.read(header.type_ids_off + i * 4, 4), 0);
    typeDescriptors.push(strings[descriptorIdx] ?? "");
  }

  const classDescriptors: string[] = [];
  for (let i = 0; i < header.class_defs; i++) {
    const classIdx = u32le(source.read(header.class_defs_off + i * 32, 4), 0);
    classDescriptors.push(typeDescriptors[classIdx] ?? "");
  }

  return {
    header,
    strings,
    type_descriptors: typeDescriptors,
    class_descriptors: classDescriptors,
    strings_truncated: stringsTruncated,
  };
}

function extractQuoted(raw: string, key: string): string | null {
  const re = new RegExp(`"${key}"\\s*:\\s*"([^"]+)"`);
  const m = re.exec(raw);
  return m?.[1] ?? null;
}

function extractMinApi(raw: string): string | null {
  const quoted = extractQuoted(raw, "min-api");
  if (quoted) {
    return quoted;
  }
  const m = /"min-api"\s*:\s*(\d+)/.exec(raw);
  return m?.[1] ?? null;
}

function markerHit(
  kind: DexCompilerMarkerHit["kind"],
  marker: string,
  raw: string,
): DexCompilerMarkerHit {
  return {
    kind,
    marker,
    raw,
    version: extractQuoted(raw, "version"),
    min_api: extractMinApi(raw),
    compilation_mode: extractQuoted(raw, "compilation-mode"),
  };
}

const COMMERCIAL_MARKERS = [
  "DexGuard",
  "guardsquare",
  "GuardSquare",
  "Promon",
  "Arxan",
  "AppSealing",
  "Verimatrix",
  "LIAPP",
] as const;

const REDEX_IDENT_RE = /(?:^|[^A-Za-z0-9_])(Redex|redex)(?:[^A-Za-z0-9_]|$)/;

export function redexMarkerIn(raw: string): string | null {
  if (raw.includes("$redex_init_class")) {
    return "$redex_init_class";
  }
  if (raw.includes("__redex_internal_original_name")) {
    return "__redex_internal_original_name";
  }
  if (raw.includes("Lredex/")) {
    return "Lredex/";
  }
  const ident = REDEX_IDENT_RE.exec(raw);
  return ident?.[1] ?? null;
}

export function scanDexCompilerMarkers(strings: string[]): DexCompilerMarkerHit[] {
  const hits: DexCompilerMarkerHit[] = [];
  const seen = new Set<string>();
  const push = (hit: DexCompilerMarkerHit) => {
    const key = `${hit.kind}\0${hit.raw}`;
    if (seen.has(key)) {
      return;
    }
    seen.add(key);
    hits.push(hit);
  };

  for (const raw of strings) {
    if (!raw) {
      continue;
    }
    const r8 = /~~R8\{[^}]*\}/.exec(raw);
    if (r8) {
      push(markerHit("r8", "~~R8", r8[0]));
    } else if (raw.includes("~~R8")) {
      push(markerHit("r8", "~~R8", raw.slice(0, 240)));
    }
    const d8 = /~~D8\{[^}]*\}/.exec(raw);
    if (d8) {
      push(markerHit("d8", "~~D8", d8[0]));
    } else if (raw.includes("~~D8")) {
      push(markerHit("d8", "~~D8", raw.slice(0, 240)));
    }
    if (raw.includes("ProGuard") || raw.includes("proguard")) {
      push(markerHit("proguard", "ProGuard", raw.slice(0, 240)));
    }
    const redexMarker = redexMarkerIn(raw);
    if (redexMarker) {
      push(markerHit("redex", redexMarker, raw.slice(0, 240)));
    }
    for (const marker of COMMERCIAL_MARKERS) {
      if (raw.includes(marker)) {
        push(markerHit("commercial", marker, raw.slice(0, 240)));
      }
    }
  }
  return hits;
}

export function scanDexBytesForMarkers(source: ByteSource, maxBytes = 8 * 1024 * 1024): DexCompilerMarkerHit[] {
  const n = Math.min(source.size, maxBytes);
  if (n <= 0) {
    return [];
  }
  const text = source.read(0, n).toString("latin1");
  const fakeStrings: string[] = [];
  const r8 = text.match(/~~R8\{[^}]{0,400}\}/g) ?? [];
  const d8 = text.match(/~~D8\{[^}]{0,400}\}/g) ?? [];
  fakeStrings.push(...r8, ...d8);
  if (text.includes("~~R8") && r8.length === 0) fakeStrings.push("~~R8");
  if (text.includes("~~D8") && d8.length === 0) fakeStrings.push("~~D8");
  if (text.includes("ProGuard")) fakeStrings.push("ProGuard");
  if (text.includes("$redex_init_class")) fakeStrings.push("$redex_init_class");
  if (text.includes("__redex_internal_original_name")) fakeStrings.push("__redex_internal_original_name");
  if (text.includes("Lredex/")) fakeStrings.push("Lredex/");
  const redexIdent = /(?:^|[^A-Za-z0-9_])(Redex|redex)(?:[^A-Za-z0-9_]|$)/.exec(text);
  if (redexIdent?.[1]) fakeStrings.push(redexIdent[1]);
  for (const marker of COMMERCIAL_MARKERS) {
    if (text.includes(marker)) fakeStrings.push(marker);
  }
  return scanDexCompilerMarkers(fakeStrings);
}
