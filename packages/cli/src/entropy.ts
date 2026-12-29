import type { ByteSource } from "./io.js";

const HISTOGRAM_SIZE = 256;
const CHUNK = 64 * 1024;

export function shannonEntropyFromHistogram(counts: Uint32Array, total: number): number {
  if (total <= 0) {
    return 0;
  }
  let entropy = 0;
  for (let i = 0; i < HISTOGRAM_SIZE; i++) {
    const count = counts[i] ?? 0;
    if (count === 0) {
      continue;
    }
    const p = count / total;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

export function shannonEntropyBuffer(buf: Buffer): number {
  const counts = new Uint32Array(HISTOGRAM_SIZE);
  for (let i = 0; i < buf.length; i++) {
    const b = buf[i] ?? 0;
    counts[b] = (counts[b] ?? 0) + 1;
  }
  return shannonEntropyFromHistogram(counts, buf.length);
}

export function shannonEntropySource(source: ByteSource, offset: number, length: number): number {
  if (length <= 0) {
    return 0;
  }
  if (offset < 0 || offset + length > source.size) {
    throw new Error("entropy range out of bounds");
  }
  const counts = new Uint32Array(HISTOGRAM_SIZE);
  let remaining = length;
  let cursor = offset;
  while (remaining > 0) {
    const n = Math.min(CHUNK, remaining);
    const chunk = source.read(cursor, n);
    for (let i = 0; i < chunk.length; i++) {
      const b = chunk[i] ?? 0;
      counts[b] = (counts[b] ?? 0) + 1;
    }
    cursor += n;
    remaining -= n;
  }
  return shannonEntropyFromHistogram(counts, length);
}

export function roundEntropy(value: number): number {
  return Math.round(value * 10000) / 10000;
}
