import { deflateRawSync } from "node:zlib";
import { crc32 } from "./crc32.mjs";

function u16(n) {
  const b = Buffer.alloc(2);
  b.writeUInt16LE(n);
  return b;
}
function u32(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32LE(n >>> 0);
  return b;
}

export function buildZip(entries, options = {}) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  const alignStored = options.alignStored === true;

  for (const entry of entries) {
    const name = Buffer.from(entry.name, "utf8");
    const data = Buffer.isBuffer(entry.data) ? entry.data : Buffer.from(entry.data ?? "");
    const method = entry.method === "deflated" ? 8 : 0;
    const payload = method === 8 ? deflateRawSync(data) : data;
    const crc = crc32(data);
    let extra = Buffer.alloc(0);
    if (alignStored && method === 0) {
      const dataOffset = offset + 30 + name.length;
      const pad = (16384 - (dataOffset % 16384)) % 16384;
      extra = Buffer.alloc(pad);
    }
    if (entry.extra) {
      extra = Buffer.concat([extra, entry.extra]);
    }
    const local = Buffer.concat([
      u32(0x04034b50),
      u16(20),
      u16(0),
      u16(method),
      u16(0),
      u16(0),
      u32(crc),
      u32(payload.length),
      u32(data.length),
      u16(name.length),
      u16(extra.length),
      name,
      extra,
      payload,
    ]);
    const central = Buffer.concat([
      u32(0x02014b50),
      u16(20),
      u16(20),
      u16(0),
      u16(method),
      u16(0),
      u16(0),
      u32(crc),
      u32(payload.length),
      u32(data.length),
      u16(name.length),
      u16(0),
      u16(0),
      u16(0),
      u16(0),
      u32(0),
      u32(offset),
      name,
    ]);
    locals.push(local);
    centrals.push(central);
    offset += local.length;
  }

  const cd = Buffer.concat(centrals);
  const eocd = Buffer.concat([
    u32(0x06054b50),
    u16(0),
    u16(0),
    u16(entries.length),
    u16(entries.length),
    u32(cd.length),
    u32(offset),
    u16(0),
  ]);
  return Buffer.concat([...locals, cd, eocd]);
}
