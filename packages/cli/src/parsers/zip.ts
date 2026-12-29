import { PAGE_16KB, type AnalyzerLimits } from "../limits.js";
import {
  BufferSource,
  FileHandle,
  IoError,
  SliceSource,
  hashStoredRange,
  inflateRawLimited,
  streamSha256,
  u16le,
  u32le,
  u64le,
  type ByteSource,
} from "../io.js";
import { createHash } from "node:crypto";

const SIG_LOCAL = 0x04034b50;
const SIG_CENTRAL = 0x02014b50;
const SIG_EOCD = 0x06054b50;
const SIG_ZIP64_EOCD = 0x06064b50;
const SIG_ZIP64_LOCATOR = 0x07064b50;
const METHOD_STORED = 0;
const METHOD_DEFLATED = 8;

export interface ZipEntry {
  name: string;
  method: number;
  method_name: "stored" | "deflated" | "other";
  flags: number;
  compressed_bytes: number;
  uncompressed_bytes: number;
  local_header_offset: number;
  data_offset: number;
  crc32: number;
  occurrence: number;
  is_directory: boolean;
}

export interface ZipArchive {
  source: FileHandle;
  entries: ZipEntry[];
  zip64: boolean;
  comment_length: number;
  central_directory_offset: number;
  central_directory_size: number;
}

export class ZipError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ZipError";
  }
}

function methodName(method: number): "stored" | "deflated" | "other" {
  if (method === METHOD_STORED) return "stored";
  if (method === METHOD_DEFLATED) return "deflated";
  return "other";
}

function findEocd(source: ByteSource): { offset: number; commentLength: number } {
  if (source.size < 22) {
    throw new ZipError("file too small to be a ZIP archive");
  }
  const maxScan = Math.min(source.size, 22 + 65535);
  const start = source.size - maxScan;
  const tail = source.read(start, maxScan);
  for (let i = tail.length - 22; i >= 0; i--) {
    if (u32le(tail, i) !== SIG_EOCD) {
      continue;
    }
    const commentLength = u16le(tail, i + 20);
    if (i + 22 + commentLength === tail.length) {
      return { offset: start + i, commentLength };
    }
  }
  throw new ZipError("ZIP End of Central Directory not found");
}

function parseZip64(
  source: ByteSource,
  eocdOffset: number,
): { entries: number; cdSize: number; cdOffset: number } | null {
  if (eocdOffset < 20) {
    return null;
  }
  const locator = source.read(eocdOffset - 20, 20);
  if (u32le(locator, 0) !== SIG_ZIP64_LOCATOR) {
    return null;
  }
  const zip64Offset = Number(u64le(locator, 8));
  if (!Number.isSafeInteger(zip64Offset) || zip64Offset < 0 || zip64Offset + 56 > source.size) {
    throw new ZipError("invalid ZIP64 EOCD offset");
  }
  const rec = source.read(zip64Offset, 56);
  if (u32le(rec, 0) !== SIG_ZIP64_EOCD) {
    throw new ZipError("ZIP64 EOCD signature mismatch");
  }
  const entries = Number(u64le(rec, 32));
  const cdSize = Number(u64le(rec, 40));
  const cdOffset = Number(u64le(rec, 48));
  if (![entries, cdSize, cdOffset].every((n) => Number.isSafeInteger(n) && n >= 0)) {
    throw new ZipError("ZIP64 sizes exceed safe integer range");
  }
  return { entries, cdSize, cdOffset };
}

function readZip64Extra(
  extra: Buffer,
  compressed32: number,
  uncompressed32: number,
  localOffset32: number,
): { compressed: number; uncompressed: number; localOffset: number } {
  let compressed = compressed32;
  let uncompressed = uncompressed32;
  let localOffset = localOffset32;
  let i = 0;
  while (i + 4 <= extra.length) {
    const id = u16le(extra, i);
    const size = u16le(extra, i + 2);
    if (i + 4 + size > extra.length) {
      break;
    }
    if (id === 0x0001) {
      let p = i + 4;
      const end = i + 4 + size;
      if (uncompressed32 === 0xffffffff) {
        if (p + 8 > end) throw new ZipError("truncated ZIP64 uncompressed size");
        uncompressed = Number(u64le(extra, p));
        p += 8;
      }
      if (compressed32 === 0xffffffff) {
        if (p + 8 > end) throw new ZipError("truncated ZIP64 compressed size");
        compressed = Number(u64le(extra, p));
        p += 8;
      }
      if (localOffset32 === 0xffffffff) {
        if (p + 8 > end) throw new ZipError("truncated ZIP64 local offset");
        localOffset = Number(u64le(extra, p));
      }
    }
    i += 4 + size;
  }
  if (![compressed, uncompressed, localOffset].every((n) => Number.isSafeInteger(n) && n >= 0)) {
    throw new ZipError("ZIP64 entry values exceed safe integer range");
  }
  return { compressed, uncompressed, localOffset };
}

function localDataOffset(source: ByteSource, localHeaderOffset: number, nameBytes: number): number {
  if (localHeaderOffset + 30 > source.size) {
    throw new ZipError("local header truncated");
  }
  const local = source.read(localHeaderOffset, 30);
  if (u32le(local, 0) !== SIG_LOCAL) {
    throw new ZipError("local header signature mismatch");
  }
  const nameLen = u16le(local, 26);
  const extraLen = u16le(local, 28);
  if (nameLen !== nameBytes) {
    // Names can theoretically differ; still use local lengths for the data offset.
  }
  const dataOffset = localHeaderOffset + 30 + nameLen + extraLen;
  if (dataOffset > source.size) {
    throw new ZipError("local header extends past end of file");
  }
  return dataOffset;
}

export function openZip(path: string, limits: AnalyzerLimits): ZipArchive {
  const source = new FileHandle(path);
  try {
    const eocd = findEocd(source);
    const eocdBuf = source.read(eocd.offset, 22);
    let entriesTotal = u16le(eocdBuf, 10);
    let cdSize = u32le(eocdBuf, 12);
    let cdOffset = u32le(eocdBuf, 16);
    let zip64 = false;
    if (entriesTotal === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      const z64 = parseZip64(source, eocd.offset);
      if (!z64) {
        throw new ZipError("ZIP64 markers present but ZIP64 EOCD locator missing");
      }
      entriesTotal = z64.entries;
      cdSize = z64.cdSize;
      cdOffset = z64.cdOffset;
      zip64 = true;
    }
    if (entriesTotal > limits.max_entries) {
      throw new ZipError(`entry count ${entriesTotal} exceeds limit ${limits.max_entries}`);
    }
    if (cdSize > limits.max_central_directory_bytes) {
      throw new ZipError("central directory exceeds size limit");
    }
    if (cdOffset + cdSize > source.size) {
      throw new ZipError("central directory extends past end of file");
    }
    const cd = source.read(cdOffset, cdSize);
    const entries: ZipEntry[] = [];
    const seen = new Map<string, number>();
    let cursor = 0;
    let totalUncompressed = 0;
    while (cursor < cd.length) {
      if (cursor + 46 > cd.length) {
        throw new ZipError("truncated central directory entry");
      }
      if (u32le(cd, cursor) !== SIG_CENTRAL) {
        throw new ZipError("central directory signature mismatch");
      }
      const flags = u16le(cd, cursor + 8);
      const method = u16le(cd, cursor + 10);
      const crc32 = u32le(cd, cursor + 16);
      const compressed32 = u32le(cd, cursor + 20);
      const uncompressed32 = u32le(cd, cursor + 24);
      const nameLen = u16le(cd, cursor + 28);
      const extraLen = u16le(cd, cursor + 30);
      const commentLen = u16le(cd, cursor + 32);
      const local32 = u32le(cd, cursor + 42);
      const headerEnd = cursor + 46 + nameLen + extraLen + commentLen;
      if (headerEnd > cd.length) {
        throw new ZipError("central directory entry extends past directory");
      }
      if (nameLen > limits.max_name_bytes) {
        throw new ZipError("entry name exceeds limit");
      }
      const name = cd.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
      const extra = cd.subarray(cursor + 46 + nameLen, cursor + 46 + nameLen + extraLen);
      const sizes = readZip64Extra(extra, compressed32, uncompressed32, local32);
      if (sizes.uncompressed > limits.max_entry_uncompressed_bytes) {
        throw new ZipError(`entry ${name} exceeds decompressed size limit`);
      }
      totalUncompressed += sizes.uncompressed;
      if (totalUncompressed > limits.max_total_uncompressed_bytes) {
        throw new ZipError("total decompressed bytes exceed limit");
      }
      const dataOffset = localDataOffset(source, sizes.localOffset, nameLen);
      if (dataOffset + sizes.compressed > source.size) {
        throw new ZipError(`entry ${name} data extends past end of file`);
      }
      const occurrence = seen.get(name) ?? 0;
      seen.set(name, occurrence + 1);
      entries.push({
        name,
        method,
        method_name: methodName(method),
        flags,
        compressed_bytes: sizes.compressed,
        uncompressed_bytes: sizes.uncompressed,
        local_header_offset: sizes.localOffset,
        data_offset: dataOffset,
        crc32,
        occurrence,
        is_directory: name.endsWith("/"),
      });
      cursor = headerEnd;
      if (entries.length > limits.max_entries) {
        throw new ZipError("entry count exceeds limit while scanning central directory");
      }
    }
    if (entries.length !== entriesTotal) {
      throw new ZipError(`central directory entry count ${entries.length} != EOCD count ${entriesTotal}`);
    }
    return {
      source,
      entries,
      zip64,
      comment_length: eocd.commentLength,
      central_directory_offset: cdOffset,
      central_directory_size: cdSize,
    };
  } catch (err) {
    source.close();
    throw err;
  }
}

export function closeZip(archive: ZipArchive): void {
  archive.source.close();
}

export function apkSha256(archive: ZipArchive): string {
  return streamSha256(archive.source);
}

export function isNativeLibName(name: string): boolean {
  return /^lib\/[^/]+\/[^/]+\.so$/.test(name);
}

export function storedAlignment16kb(entry: ZipEntry): boolean | null {
  if (entry.method !== METHOD_STORED) {
    return null;
  }
  return entry.data_offset % PAGE_16KB === 0;
}

export function readCompressed(archive: ZipArchive, entry: ZipEntry): Buffer {
  return archive.source.read(entry.data_offset, entry.compressed_bytes);
}

export function inflateEntry(archive: ZipArchive, entry: ZipEntry, limits: AnalyzerLimits): Buffer {
  if (entry.uncompressed_bytes > limits.max_entry_uncompressed_bytes) {
    throw new ZipError(`entry ${entry.name} exceeds decompressed size limit`);
  }
  if (entry.method === METHOD_STORED) {
    if (entry.compressed_bytes !== entry.uncompressed_bytes) {
      throw new ZipError(`stored entry ${entry.name} has mismatched sizes`);
    }
    return archive.source.read(entry.data_offset, entry.uncompressed_bytes);
  }
  if (entry.method === METHOD_DEFLATED) {
    const compressed = readCompressed(archive, entry);
    const inflated = inflateRawLimited(compressed, limits.max_entry_uncompressed_bytes);
    if (inflated.length !== entry.uncompressed_bytes) {
      throw new ZipError(`deflated entry ${entry.name} size mismatch`);
    }
    return inflated;
  }
  throw new ZipError(`unsupported compression method ${entry.method} for ${entry.name}`);
}

export function hashEntryUncompressed(archive: ZipArchive, entry: ZipEntry, limits: AnalyzerLimits): string {
  if (entry.is_directory && entry.uncompressed_bytes === 0) {
    return createHash("sha256").update(Buffer.alloc(0)).digest("hex");
  }
  if (entry.method === METHOD_STORED) {
    return hashStoredRange(archive.source, entry.data_offset, entry.uncompressed_bytes);
  }
  if (entry.method === METHOD_DEFLATED) {
    const inflated = inflateEntry(archive, entry, limits);
    return createHash("sha256").update(inflated).digest("hex");
  }
  // Hash compressed payload for unsupported methods so provenance remains complete.
  return hashStoredRange(archive.source, entry.data_offset, entry.compressed_bytes);
}

export function entrySource(archive: ZipArchive, entry: ZipEntry, limits: AnalyzerLimits): ByteSource {
  if (entry.method === METHOD_STORED) {
    return new SliceSource(archive.source, entry.data_offset, entry.uncompressed_bytes);
  }
  return new BufferSource(inflateEntry(archive, entry, limits));
}

export function lastEntriesByName(entries: ZipEntry[]): Map<string, ZipEntry> {
  const map = new Map<string, ZipEntry>();
  for (const entry of entries) {
    map.set(entry.name, entry);
  }
  return map;
}

export function duplicateNameCount(entries: ZipEntry[]): number {
  const counts = new Map<string, number>();
  for (const entry of entries) {
    counts.set(entry.name, (counts.get(entry.name) ?? 0) + 1);
  }
  let dups = 0;
  for (const n of counts.values()) {
    if (n > 1) dups += 1;
  }
  return dups;
}

export { IoError };
