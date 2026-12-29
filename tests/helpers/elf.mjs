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
function u64(n) {
  const b = Buffer.alloc(8);
  b.writeBigUInt64LE(BigInt(n));
  return b;
}

function align(n, a) {
  return (n + (a - 1)) & ~(a - 1);
}

function cstrings(names) {
  const parts = [Buffer.from([0])];
  const offsets = { "": 0 };
  let off = 1;
  for (const name of names) {
    if (offsets[name] !== undefined) continue;
    offsets[name] = off;
    const buf = Buffer.from(`${name}\0`, "utf8");
    parts.push(buf);
    off += buf.length;
  }
  return { blob: Buffer.concat(parts), offsets };
}

function dynsym64(entries, strOff) {
  const buf = Buffer.alloc((entries.length + 1) * 24);
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const off = (i + 1) * 24;
    const info = ((e.bind ?? 1) << 4) | (e.type ?? 2);
    buf.writeUInt32LE(strOff[e.name] ?? 0, off);
    buf[off + 4] = info;
    buf.writeUInt16LE(e.defined === false ? 0 : 1, off + 6);
    buf.writeBigUInt64LE(BigInt(e.value ?? 0x1000), off + 8);
    buf.writeBigUInt64LE(BigInt(e.size ?? 16), off + 16);
  }
  return buf;
}

function dynsym32(entries, strOff) {
  const buf = Buffer.alloc((entries.length + 1) * 16);
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const off = (i + 1) * 16;
    const info = ((e.bind ?? 1) << 4) | (e.type ?? 2);
    buf.writeUInt32LE(strOff[e.name] ?? 0, off);
    buf.writeUInt32LE(e.value ?? 0x1000, off + 4);
    buf.writeUInt32LE(e.size ?? 16, off + 8);
    buf[off + 12] = info;
    buf.writeUInt16LE(e.defined === false ? 0 : 1, off + 14);
  }
  return buf;
}

function sysvHash(nchain) {
  const nbucket = 1;
  const buf = Buffer.alloc(8 + nbucket * 4 + nchain * 4);
  buf.writeUInt32LE(nbucket, 0);
  buf.writeUInt32LE(nchain, 4);
  buf.writeUInt32LE(nchain > 1 ? 1 : 0, 8);
  return buf;
}

function highEntropyBytes(n, seed = 0x12345678) {
  const buf = Buffer.alloc(n);
  let x = seed >>> 0;
  for (let i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >>> 17;
    x ^= x << 5;
    buf[i] = x & 0xff;
  }
  return buf;
}

export function buildElf(opts = {}) {
  const is64 = opts.class !== 32;
  const machine = opts.machine ?? (is64 ? 183 : 40);
  const pAlign = opts.pAlign ?? 16384;
  const vaddrBias = opts.vaddrBias ?? 0;
  const withText = opts.withText !== false;
  const textSize = opts.textSize ?? 4096;
  const loadFlags = opts.rwx === true ? 7 : (opts.loadFlags ?? 5);
  const needed = opts.needed ?? ["libc.so"];
  const exports = opts.exports ?? [];
  const undefinedJava = opts.undefinedJava ?? [];
  const symtabCount = opts.symtabCount ?? 0;
  const includeJniOnLoad = opts.jniOnLoad === true;
  const sectionless = opts.sectionless === true;
  const ptNoteSize = opts.ptNoteHighEntropy ? (opts.ptNoteSize ?? 8192) : 0;
  const goNoptrSize = opts.goNoptrdataHighEntropy ? (opts.goNoptrdataSize ?? 8192) : 0;

  const dynNames = [...needed];
  const dynEntries = [];
  if (includeJniOnLoad) {
    dynEntries.push({ name: "JNI_OnLoad", defined: true });
    dynNames.push("JNI_OnLoad");
  }
  for (const name of exports) {
    dynEntries.push({ name, defined: true });
    dynNames.push(name);
  }
  for (const name of undefinedJava) {
    dynEntries.push({ name, defined: false });
    dynNames.push(name);
  }
  const { blob: dynstr, offsets } = cstrings(dynNames);
  const dynsym = is64 ? dynsym64(dynEntries, offsets) : dynsym32(dynEntries, offsets);
  const hash = sysvHash(dynEntries.length + 1);

  const shNames = ["", ".dynstr", ".dynsym", ".dynamic", ".text", ".symtab", ".strtab", ".shstrtab"];
  if (goNoptrSize > 0) {
    shNames.push(".noptrdata");
  }
  const { blob: shstrtab, offsets: shOff } = cstrings(shNames.filter(Boolean));

  const ehsize = is64 ? 64 : 52;
  const phentsize = is64 ? 56 : 32;
  const phnum = ptNoteSize > 0 ? 3 : 2;
  const shnum = goNoptrSize > 0 ? 9 : 8;
  const shentsize = is64 ? 64 : 40;
  let cursor = ehsize + phentsize * phnum;

  const dynstrOff = cursor;
  cursor += dynstr.length;
  cursor = align(cursor, 8);
  const dynsymOff = cursor;
  cursor += dynsym.length;
  cursor = align(cursor, 8);
  const hashOff = cursor;
  cursor += hash.length;
  cursor = align(cursor, 8);

  const dynEntSize = is64 ? 16 : 8;
  const dynamicSize = (needed.length + 6) * dynEntSize;
  const dynamicOff = cursor;
  cursor += dynamicSize;
  cursor = align(cursor, 16);

  const textOff = cursor;
  const textBytes = withText ? textSize : 0;
  cursor += textBytes;
  cursor = align(cursor, 8);

  const symEnt = is64 ? 24 : 16;
  const symtabSize = symtabCount > 0 ? symtabCount * symEnt : 0;
  const symtabOff = cursor;
  cursor += symtabSize;
  const strtabOff = cursor;
  const strtab = Buffer.from("\0");
  cursor += strtab.length;
  cursor = align(cursor, 4);
  const shstrOff = cursor;
  cursor += shstrtab.length;
  cursor = align(cursor, 8);
  const goNoptrOff = cursor;
  cursor += goNoptrSize;
  cursor = align(cursor, 8);
  const loadFileSize = cursor;
  const ptNoteOff = cursor;
  cursor += ptNoteSize;
  const shoff = sectionless ? 0 : cursor;

  const fileSize = sectionless ? cursor : shoff + shentsize * shnum;
  const buf = Buffer.alloc(fileSize);

  buf[0] = 0x7f;
  buf[1] = 0x45;
  buf[2] = 0x4c;
  buf[3] = 0x46;
  buf[4] = is64 ? 2 : 1;
  buf[5] = 1;
  buf[6] = 1;
  buf.writeUInt16LE(3, 16);
  buf.writeUInt16LE(machine, 18);
  buf.writeUInt32LE(1, 20);
  if (is64) {
    buf.writeBigUInt64LE(0n, 24);
    buf.writeBigUInt64LE(BigInt(ehsize), 32);
    buf.writeBigUInt64LE(BigInt(shoff), 40);
    buf.writeUInt16LE(ehsize, 52);
    buf.writeUInt16LE(phentsize, 54);
    buf.writeUInt16LE(phnum, 56);
    buf.writeUInt16LE(sectionless ? 0 : shentsize, 58);
    buf.writeUInt16LE(sectionless ? 0 : shnum, 60);
    buf.writeUInt16LE(sectionless ? 0 : 7, 62);
  } else {
    buf.writeUInt32LE(0, 24);
    buf.writeUInt32LE(ehsize, 28);
    buf.writeUInt32LE(shoff, 32);
    buf.writeUInt16LE(ehsize, 40);
    buf.writeUInt16LE(phentsize, 42);
    buf.writeUInt16LE(phnum, 44);
    buf.writeUInt16LE(sectionless ? 0 : shentsize, 46);
    buf.writeUInt16LE(sectionless ? 0 : shnum, 48);
    buf.writeUInt16LE(sectionless ? 0 : 7, 50);
  }

  function writePh(index, type, offset, vaddr, filesz, memsz, alignVal) {
    const off = ehsize + index * phentsize;
    if (is64) {
      buf.writeUInt32LE(type, off);
      buf.writeUInt32LE(loadFlags, off + 4);
      buf.writeBigUInt64LE(BigInt(offset), off + 8);
      buf.writeBigUInt64LE(BigInt(vaddr), off + 16);
      buf.writeBigUInt64LE(BigInt(vaddr), off + 24);
      buf.writeBigUInt64LE(BigInt(filesz), off + 32);
      buf.writeBigUInt64LE(BigInt(memsz), off + 40);
      buf.writeBigUInt64LE(BigInt(alignVal), off + 48);
    } else {
      buf.writeUInt32LE(type, off);
      buf.writeUInt32LE(offset, off + 4);
      buf.writeUInt32LE(vaddr, off + 8);
      buf.writeUInt32LE(vaddr, off + 12);
      buf.writeUInt32LE(filesz, off + 16);
      buf.writeUInt32LE(memsz, off + 20);
      buf.writeUInt32LE(loadFlags, off + 24);
      buf.writeUInt32LE(alignVal, off + 28);
    }
  }

  writePh(0, 1, 0, vaddrBias, loadFileSize, loadFileSize, pAlign);
  writePh(1, 2, dynamicOff, dynamicOff + vaddrBias, dynamicSize, dynamicSize, 8);
  if (ptNoteSize > 0) {
    writePh(2, 4, ptNoteOff, ptNoteOff + vaddrBias, ptNoteSize, ptNoteSize, 4);
    highEntropyBytes(ptNoteSize, 0xabcdef01).copy(buf, ptNoteOff);
  }
  if (goNoptrSize > 0) {
    highEntropyBytes(goNoptrSize, 0x10203040).copy(buf, goNoptrOff);
  }

  dynstr.copy(buf, dynstrOff);
  dynsym.copy(buf, dynsymOff);
  hash.copy(buf, hashOff);

  let dp = dynamicOff;
  function writeDyn(tag, val) {
    if (is64) {
      buf.writeBigInt64LE(BigInt(tag), dp);
      buf.writeBigUInt64LE(BigInt(val), dp + 8);
      dp += 16;
    } else {
      buf.writeInt32LE(tag, dp);
      buf.writeUInt32LE(val >>> 0, dp + 4);
      dp += 8;
    }
  }
  for (const name of needed) {
    writeDyn(1, offsets[name]);
  }
  writeDyn(4, hashOff + vaddrBias);
  writeDyn(5, dynstrOff + vaddrBias); // DT_STRTAB uses vaddr; our LOAD maps offset->vaddr with bias, and LOAD starts at 0 so vaddr = offset + bias only if we set p_vaddr = bias and p_offset = 0. Then vaddr of dynstr is dynstrOff + bias.
  writeDyn(6, dynsymOff + vaddrBias);
  writeDyn(10, dynstr.length);
  writeDyn(11, is64 ? 24 : 16);
  writeDyn(0, 0);

  if (withText) {
    if (opts.highEntropyText) {
      highEntropyBytes(textBytes).copy(buf, textOff);
    } else {
      buf.fill(0x90, textOff, textOff + textBytes);
    }
  }
  if (opts.upxMarker) {
    const marker = Buffer.from("UPX!", "ascii");
    marker.copy(buf, Math.min(textOff, buf.length - marker.length));
  }
  if (symtabCount > 0) {
    buf.fill(0, symtabOff, symtabOff + symtabSize);
  }
  strtab.copy(buf, strtabOff);
  shstrtab.copy(buf, shstrOff);

  function writeSh(index, name, type, offset, size, link, entsize) {
    const off = shoff + index * shentsize;
    buf.writeUInt32LE(shOff[name] ?? 0, off);
    buf.writeUInt32LE(type, off + 4);
    if (is64) {
      buf.writeBigUInt64LE(0n, off + 8);
      buf.writeBigUInt64LE(BigInt(offset), off + 24);
      buf.writeBigUInt64LE(BigInt(size), off + 32);
      buf.writeUInt32LE(link, off + 40);
      buf.writeBigUInt64LE(BigInt(entsize), off + 56);
    } else {
      buf.writeUInt32LE(0, off + 8);
      buf.writeUInt32LE(offset, off + 16);
      buf.writeUInt32LE(size, off + 20);
      buf.writeUInt32LE(link, off + 24);
      buf.writeUInt32LE(entsize, off + 36);
    }
  }

  if (!sectionless) {
    writeSh(0, "", 0, 0, 0, 0, 0);
    writeSh(1, ".dynstr", 3, dynstrOff, dynstr.length, 0, 0);
    writeSh(2, ".dynsym", 11, dynsymOff, dynsym.length, 1, is64 ? 24 : 16);
    writeSh(3, ".dynamic", 6, dynamicOff, dynamicSize, 1, dynEntSize);
    writeSh(4, ".text", 1, textOff, textBytes, 0, 0);
    writeSh(5, ".symtab", 2, symtabOff, symtabSize, 6, symEnt);
    writeSh(6, ".strtab", 3, strtabOff, strtab.length, 0, 0);
    writeSh(7, ".shstrtab", 3, shstrOff, shstrtab.length, 0, 0);
    if (goNoptrSize > 0) {
      writeSh(8, ".noptrdata", 1, goNoptrOff, goNoptrSize, 0, 0);
    }

    if (opts.omitSymtab) {
      const off = shoff + 5 * shentsize;
      buf.writeUInt32LE(0, off);
      buf.writeUInt32LE(0, off + 4);
      if (is64) buf.writeBigUInt64LE(0n, off + 32);
      else buf.writeUInt32LE(0, off + 20);
    }
  }

  return buf;
}
