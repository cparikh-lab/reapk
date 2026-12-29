import { DEX_INDEX_CEILING } from "../limits.js";
import { u32le, type ByteSource } from "../io.js";

export interface DexHeader {
  magic: string;
  version: string;
  file_size: number;
  header_size: number;
  endian_tag: number;
  string_ids: number;
  type_ids: number;
  proto_ids: number;
  field_ids: number;
  method_ids: number;
  class_defs: number;
  string_ids_headroom: number | null;
  type_ids_headroom: number;
  proto_ids_headroom: number;
  field_ids_headroom: number;
  method_ids_headroom: number;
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
    type_ids: typeIds,
    proto_ids: protoIds,
    field_ids: fieldIds,
    method_ids: methodIds,
    class_defs: classDefs,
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
