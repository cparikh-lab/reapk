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

function uleb128(value) {
  const bytes = [];
  let n = value >>> 0;
  while (n > 0x7f) {
    bytes.push((n & 0x7f) | 0x80);
    n >>>= 7;
  }
  bytes.push(n);
  return Buffer.from(bytes);
}

function encodeMutf8(str) {
  const payload = Buffer.from(str, "utf8");
  return Buffer.concat([uleb128(str.length), payload, Buffer.from([0])]);
}

function align4(n) {
  return (n + 3) & ~3;
}

export function descriptorForClass(name) {
  if (name.startsWith("L") && name.endsWith(";")) return name;
  return `L${name.replace(/\./g, "/")};`;
}

export function buildFullDex(opts = {}) {
  const classNames = opts.classNames ?? ["com.example.MainActivity"];
  const extraStrings = opts.extraStrings ?? [];
  const extraTypes = opts.extraTypes ?? [];
  const classDescriptors = classNames.map(descriptorForClass);
  const typeDescriptors = [...new Set([...classDescriptors, ...extraTypes])];
  const strings = [...new Set([...typeDescriptors, ...extraStrings, ...classNames])];
  const stringIndex = Object.fromEntries(strings.map((s, i) => [s, i]));

  const headerSize = 112;
  const stringIdsOff = headerSize;
  const typeIdsOff = stringIdsOff + strings.length * 4;
  const classDefsOff = typeIdsOff + typeDescriptors.length * 4;
  let dataOff = align4(classDefsOff + classDescriptors.length * 32);

  const stringData = strings.map(encodeMutf8);
  const stringDataOffs = [];
  let cursor = dataOff;
  for (const item of stringData) {
    stringDataOffs.push(cursor);
    cursor += item.length;
  }
  const fileSize = cursor;
  const buf = Buffer.alloc(fileSize);
  buf.write("dex\n035\0", 0, 8, "binary");
  buf.writeUInt32LE(fileSize, 32);
  buf.writeUInt32LE(headerSize, 36);
  buf.writeUInt32LE(0x12345678, 40);
  buf.writeUInt32LE(strings.length, 56);
  buf.writeUInt32LE(stringIdsOff, 60);
  buf.writeUInt32LE(typeDescriptors.length, 64);
  buf.writeUInt32LE(typeIdsOff, 68);
  buf.writeUInt32LE(0, 72);
  buf.writeUInt32LE(typeIdsOff, 76);
  buf.writeUInt32LE(0, 80);
  buf.writeUInt32LE(typeIdsOff, 84);
  buf.writeUInt32LE(0, 88);
  buf.writeUInt32LE(typeIdsOff, 92);
  buf.writeUInt32LE(classDescriptors.length, 96);
  buf.writeUInt32LE(classDefsOff, 100);
  buf.writeUInt32LE(fileSize - dataOff, 104);
  buf.writeUInt32LE(dataOff, 108);

  for (let i = 0; i < strings.length; i++) {
    buf.writeUInt32LE(stringDataOffs[i], stringIdsOff + i * 4);
  }
  for (let i = 0; i < typeDescriptors.length; i++) {
    buf.writeUInt32LE(stringIndex[typeDescriptors[i]], typeIdsOff + i * 4);
  }
  for (let i = 0; i < classDescriptors.length; i++) {
    const off = classDefsOff + i * 32;
    const typeIdx = typeDescriptors.indexOf(classDescriptors[i]);
    buf.writeUInt32LE(typeIdx, off);
    buf.writeUInt32LE(0x1, off + 4);
    buf.writeUInt32LE(0xffffffff, off + 8);
    buf.writeUInt32LE(0, off + 12);
    buf.writeUInt32LE(0xffffffff, off + 16);
    buf.writeUInt32LE(0, off + 20);
    buf.writeUInt32LE(0, off + 24);
    buf.writeUInt32LE(0, off + 28);
  }
  cursor = dataOff;
  for (const item of stringData) {
    item.copy(buf, cursor);
    cursor += item.length;
  }
  return buf;
}
