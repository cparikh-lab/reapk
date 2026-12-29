import { closeSync, fstatSync, openSync, readSync } from "node:fs";
import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";

export class IoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "IoError";
  }
}

export interface ByteSource {
  size: number;
  read(offset: number, length: number): Buffer;
}

export class FileHandle implements ByteSource {
  readonly fd: number;
  readonly size: number;
  readonly path: string;

  constructor(path: string) {
    this.path = path;
    this.fd = openSync(path, "r");
    this.size = fstatSync(this.fd).size;
  }

  read(offset: number, length: number): Buffer {
    if (offset < 0 || length < 0) {
      throw new IoError("negative read");
    }
    if (offset > this.size) {
      throw new IoError("read past end of file");
    }
    const want = Math.min(length, this.size - offset);
    const buf = Buffer.alloc(want);
    let got = 0;
    while (got < want) {
      const n = readSync(this.fd, buf, got, want - got, offset + got);
      if (n === 0) {
        break;
      }
      got += n;
    }
    if (got !== want) {
      throw new IoError("truncated read");
    }
    return buf;
  }

  close(): void {
    closeSync(this.fd);
  }
}

export class BufferSource implements ByteSource {
  constructor(private readonly buf: Buffer) {}
  get size(): number {
    return this.buf.length;
  }
  read(offset: number, length: number): Buffer {
    if (offset < 0 || length < 0 || offset + length > this.buf.length) {
      throw new IoError("buffer read out of range");
    }
    return this.buf.subarray(offset, offset + length);
  }
}

export class SliceSource implements ByteSource {
  constructor(
    private readonly inner: ByteSource,
    private readonly base: number,
    readonly size: number,
  ) {}
  read(offset: number, length: number): Buffer {
    if (offset < 0 || length < 0 || offset + length > this.size) {
      throw new IoError("slice read out of range");
    }
    return this.inner.read(this.base + offset, length);
  }
}

export function streamSha256(source: ByteSource, chunkSize = 1024 * 1024): string {
  const hash = createHash("sha256");
  let offset = 0;
  while (offset < source.size) {
    const n = Math.min(chunkSize, source.size - offset);
    hash.update(source.read(offset, n));
    offset += n;
  }
  return hash.digest("hex");
}

export function hashStoredRange(source: ByteSource, offset: number, length: number): string {
  return streamSha256(new SliceSource(source, offset, length));
}

export function inflateRawLimited(compressed: Buffer, maxOut: number): Buffer {
  const out = inflateRawSync(compressed, { maxOutputLength: maxOut });
  if (out.length > maxOut) {
    throw new IoError("decompressed size exceeds limit");
  }
  return out;
}

export function u16le(buf: Buffer, offset: number): number {
  if (offset + 2 > buf.length) {
    throw new IoError("truncated u16");
  }
  return buf.readUInt16LE(offset);
}

export function u32le(buf: Buffer, offset: number): number {
  if (offset + 4 > buf.length) {
    throw new IoError("truncated u32");
  }
  return buf.readUInt32LE(offset);
}

export function u64le(buf: Buffer, offset: number): bigint {
  if (offset + 8 > buf.length) {
    throw new IoError("truncated u64");
  }
  return buf.readBigUInt64LE(offset);
}

export function u16be(buf: Buffer, offset: number): number {
  if (offset + 2 > buf.length) {
    throw new IoError("truncated u16be");
  }
  return buf.readUInt16BE(offset);
}
