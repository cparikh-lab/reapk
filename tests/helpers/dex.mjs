export function buildDex(counts = {}) {
  const buf = Buffer.alloc(112);
  buf.write("dex\n035\0", 0, 8, "binary");
  buf.writeUInt32LE(112, 32);
  buf.writeUInt32LE(112, 36);
  buf.writeUInt32LE(0x12345678, 40);
  buf.writeUInt32LE(counts.string_ids ?? 10, 56);
  buf.writeUInt32LE(112, 60);
  buf.writeUInt32LE(counts.type_ids ?? 4, 64);
  buf.writeUInt32LE(112, 68);
  buf.writeUInt32LE(counts.proto_ids ?? 3, 72);
  buf.writeUInt32LE(112, 76);
  buf.writeUInt32LE(counts.field_ids ?? 5, 80);
  buf.writeUInt32LE(112, 84);
  buf.writeUInt32LE(counts.method_ids ?? 6, 88);
  buf.writeUInt32LE(112, 92);
  buf.writeUInt32LE(counts.class_defs ?? 2, 96);
  buf.writeUInt32LE(112, 100);
  return buf;
}
