import {
  ELF_EXEC_ENTROPY_MIN_BYTES,
  ELF_EXEC_ENTROPY_THRESHOLD,
  ELF_NOTE_ENTROPY_MIN_BYTES,
  ELF_NOTE_ENTROPY_THRESHOLD,
  ELF_SECTION_ENTROPY_THRESHOLD,
  PAGE_16KB,
  SYMTAB_RESIDUAL_MAX,
} from "../limits.js";
import { roundEntropy, shannonEntropySource } from "../entropy.js";
import { u16le, u32le, u64le, type ByteSource } from "../io.js";

const PT_LOAD = 1;
const PT_DYNAMIC = 2;
const PT_NOTE = 4;
const PF_X = 1;
const PF_W = 2;
const PF_R = 4;
const DT_NULL = 0;
const DT_NEEDED = 1;
const DT_HASH = 4;
const DT_STRTAB = 5;
const DT_SYMTAB = 6;
const DT_STRSZ = 10;
const DT_SYMENT = 11;
const DT_GNU_HASH = 0x6ffffef5;
const SHT_SYMTAB = 2;
const SHT_DYNSYM = 11;
const SHT_STRTAB = 3;
const SHT_DYNAMIC = 6;
const STT_FUNC = 2;
const STT_GNU_IFUNC = 10;
const STB_GLOBAL = 1;
const STB_WEAK = 2;
const SHN_UNDEF = 0;
const MAX_DYNSYM_SCAN = 4_000_000;

const ABI_EXPECT: Record<string, { class: 32 | 64; machine: number }> = {
  "armeabi-v7a": { class: 32, machine: 40 },
  armeabi: { class: 32, machine: 40 },
  "arm64-v8a": { class: 64, machine: 183 },
  x86: { class: 32, machine: 3 },
  x86_64: { class: 64, machine: 62 },
  riscv64: { class: 64, machine: 243 },
};

export type SymtabHygiene = "stripped_clean" | "residual_stub" | "retained_symtab" | "unknown";

export interface ElfLoadSegment {
  offset: number;
  vaddr: number;
  align: number;
  filesz: number;
  memsz: number;
  flags: number;
  congruent_16kb: boolean;
  align_16kb: boolean;
  executable: boolean;
  writable: boolean;
  readable: boolean;
  entropy: number | null;
}

export interface ElfInfo {
  class: 32 | 64;
  machine: number;
  type: number;
  abi: string | null;
  abi_match: boolean | null;
  loads: ElfLoadSegment[];
  pt_load_16kb: boolean | "unknown";
  text_bytes: number | null;
  has_text: boolean;
  section_headers_present: boolean;
  symtab_hygiene: SymtabHygiene;
  symtab_count: number;
  dynsym_count: number;
  dynsym_count_known: boolean;
  dt_needed: string[];
  jni_onload: boolean;
  java_exports_defined: string[];
  java_exports_undefined: string[];
  defined_exports: string[];
  jni_density_per_mib_text: number | "unknown";
  e_shnum: number;
  shstrtab_present: boolean;
  exec_entropy: number | null;
  text_entropy: number | null;
  max_load_segment_entropy: number | null;
  max_note_or_non_load_entropy: number | null;
  has_rwx_load_segment: boolean;
  suspected_encrypted_or_packed: boolean;
  packer_markers: string[];
  high_entropy_nonstandard_sections: string[];
  encryption_evidence: string[];
  superpack_markers: string[];
}

export class ElfError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ElfError";
  }
}

function readU16(source: ByteSource, offset: number): number {
  return u16le(source.read(offset, 2), 0);
}
function readU32(source: ByteSource, offset: number): number {
  return u32le(source.read(offset, 4), 0);
}
function readU64(source: ByteSource, offset: number): bigint {
  return u64le(source.read(offset, 8), 0);
}

function safeNumber(value: bigint, label: string): number {
  if (value > BigInt(Number.MAX_SAFE_INTEGER)) {
    throw new ElfError(`${label} exceeds safe integer range`);
  }
  return Number(value);
}

function cstring(buf: Buffer, offset: number): string {
  if (offset < 0 || offset >= buf.length) {
    return "";
  }
  let end = offset;
  while (end < buf.length && buf[end] !== 0) {
    end += 1;
  }
  return buf.subarray(offset, end).toString("utf8");
}

function stripVersion(name: string): string {
  const at = name.indexOf("@");
  return at === -1 ? name : name.slice(0, at);
}

function vaddrToOffset(loads: ElfLoadSegment[], vaddr: number): number | null {
  for (const load of loads) {
    if (vaddr >= load.vaddr && vaddr < load.vaddr + load.memsz) {
      const delta = vaddr - load.vaddr;
      if (delta < load.filesz) {
        return load.offset + delta;
      }
    }
  }
  return null;
}

function dynsymCountFromSysvHash(source: ByteSource, hashOff: number): number | null {
  if (hashOff < 0 || hashOff + 8 > source.size) {
    return null;
  }
  const nchain = readU32(source, hashOff + 4);
  if (nchain === 0 || nchain > MAX_DYNSYM_SCAN) {
    return null;
  }
  return nchain;
}

function dynsymCountFromGnuHash(source: ByteSource, hashOff: number, is64: boolean): number | null {
  if (hashOff < 0 || hashOff + 16 > source.size) {
    return null;
  }
  const nbuckets = readU32(source, hashOff);
  const symoffset = readU32(source, hashOff + 4);
  const bloomSize = readU32(source, hashOff + 8);
  if (nbuckets === 0 || nbuckets > MAX_DYNSYM_SCAN || bloomSize > MAX_DYNSYM_SCAN) {
    return null;
  }
  const wordSize = is64 ? 8 : 4;
  const bucketsOff = hashOff + 16 + bloomSize * wordSize;
  if (bucketsOff + nbuckets * 4 > source.size) {
    return null;
  }
  let maxBucket = 0;
  for (let i = 0; i < nbuckets; i++) {
    const bucket = readU32(source, bucketsOff + i * 4);
    if (bucket > maxBucket) {
      maxBucket = bucket;
    }
  }
  if (maxBucket < symoffset) {
    return Math.max(symoffset, 1);
  }
  const chainsOff = bucketsOff + nbuckets * 4;
  let idx = maxBucket;
  while (idx < MAX_DYNSYM_SCAN) {
    const chainOff = chainsOff + (idx - symoffset) * 4;
    if (chainOff + 4 > source.size) {
      return null;
    }
    const chain = readU32(source, chainOff);
    idx += 1;
    if ((chain & 1) !== 0) {
      return idx;
    }
  }
  return null;
}

export function parseAbiFromPath(path: string): string | null {
  const m = /^lib\/([^/]+)\//.exec(path);
  return m?.[1] ?? null;
}

export function parseElf(source: ByteSource, abi: string | null): ElfInfo {
  if (source.size < 16) {
    throw new ElfError("ELF too small");
  }
  const ident = source.read(0, 16);
  if (ident[0] !== 0x7f || ident[1] !== 0x45 || ident[2] !== 0x4c || ident[3] !== 0x46) {
    throw new ElfError("ELF magic mismatch");
  }
  const elfClass = ident[4];
  const data = ident[5];
  if (data !== 1) {
    throw new ElfError("only little-endian ELF is supported");
  }
  if (elfClass !== 1 && elfClass !== 2) {
    throw new ElfError("unknown ELF class");
  }
  const is64 = elfClass === 2;
  const headerSize = is64 ? 64 : 52;
  if (source.size < headerSize) {
    throw new ElfError("truncated ELF header");
  }
  const type = readU16(source, 16);
  const machine = readU16(source, 18);
  const phoff = is64 ? safeNumber(readU64(source, 32), "e_phoff") : readU32(source, 28);
  const shoff = is64 ? safeNumber(readU64(source, 40), "e_shoff") : readU32(source, 32);
  const phentsize = readU16(source, is64 ? 54 : 42);
  const phnum = readU16(source, is64 ? 56 : 44);
  const shentsize = readU16(source, is64 ? 58 : 46);
  const shnum = readU16(source, is64 ? 60 : 48);
  const shstrndx = readU16(source, is64 ? 62 : 50);

  const loads: ElfLoadSegment[] = [];
  const nonLoadSegments: Array<{ type: number; offset: number; filesz: number }> = [];
  let dynamicOff: number | null = null;
  let dynamicSize = 0;
  const expectedPh = is64 ? 56 : 32;
  if (phnum > 0 && phentsize < expectedPh) {
    throw new ElfError("program header entry too small");
  }
  for (let i = 0; i < phnum; i++) {
    const off = phoff + i * phentsize;
    if (off + expectedPh > source.size) {
      throw new ElfError("truncated program header");
    }
    const pType = readU32(source, off);
    const pFlags = is64 ? readU32(source, off + 4) : readU32(source, off + 24);
    const pOffset = is64 ? safeNumber(readU64(source, off + 8), "p_offset") : readU32(source, off + 4);
    const pVaddr = is64 ? safeNumber(readU64(source, off + 16), "p_vaddr") : readU32(source, off + 8);
    const pFilesz = is64 ? safeNumber(readU64(source, off + 32), "p_filesz") : readU32(source, off + 16);
    const pMemsz = is64 ? safeNumber(readU64(source, off + 40), "p_memsz") : readU32(source, off + 20);
    const pAlign = is64 ? safeNumber(readU64(source, off + 48), "p_align") : readU32(source, off + 28);
    if (pType === PT_LOAD) {
      const congruent = ((pVaddr - pOffset) % PAGE_16KB + PAGE_16KB) % PAGE_16KB === 0;
      loads.push({
        offset: pOffset,
        vaddr: pVaddr,
        align: pAlign,
        filesz: pFilesz,
        memsz: pMemsz,
        flags: pFlags,
        congruent_16kb: congruent,
        align_16kb: pAlign >= PAGE_16KB,
        executable: (pFlags & PF_X) !== 0,
        writable: (pFlags & PF_W) !== 0,
        readable: (pFlags & PF_R) !== 0,
        entropy: null,
      });
    } else if (pType === PT_DYNAMIC) {
      dynamicOff = pOffset;
      dynamicSize = pFilesz;
      nonLoadSegments.push({ type: pType, offset: pOffset, filesz: pFilesz });
    } else if (pType !== PT_LOAD) {
      nonLoadSegments.push({ type: pType, offset: pOffset, filesz: pFilesz });
    }
  }

  let ptLoad: boolean | "unknown" = "unknown";
  if (loads.length > 0) {
    ptLoad = loads.every((l) => l.align_16kb && l.congruent_16kb);
  }

  const sections: Array<{
    name: string;
    type: number;
    offset: number;
    size: number;
    link: number;
    entsize: number;
  }> = [];
  const sectionHeadersPresent = shnum > 0 && shentsize > 0 && shoff > 0;
  let shstrtabReadable = false;
  if (sectionHeadersPresent) {
    const expectedSh = is64 ? 64 : 40;
    if (shentsize < expectedSh) {
      throw new ElfError("section header entry too small");
    }
    const raw: Array<{ nameOff: number; type: number; offset: number; size: number; link: number; entsize: number }> = [];
    for (let i = 0; i < shnum; i++) {
      const off = shoff + i * shentsize;
      if (off + expectedSh > source.size) {
        throw new ElfError("truncated section header");
      }
      raw.push({
        nameOff: readU32(source, off),
        type: readU32(source, off + 4),
        offset: is64 ? safeNumber(readU64(source, off + 24), "sh_offset") : readU32(source, off + 16),
        size: is64 ? safeNumber(readU64(source, off + 32), "sh_size") : readU32(source, off + 20),
        link: readU32(source, off + (is64 ? 40 : 24)),
        entsize: is64 ? safeNumber(readU64(source, off + 56), "sh_entsize") : readU32(source, off + 36),
      });
    }
    let shstr = Buffer.alloc(0);
    if (shstrndx < raw.length) {
      const str = raw[shstrndx]!;
      if (str.offset + str.size <= source.size && str.size > 0) {
        shstr = source.read(str.offset, str.size);
        shstrtabReadable = true;
      }
    }
    for (const s of raw) {
      sections.push({
        name: cstring(shstr, s.nameOff),
        type: s.type,
        offset: s.offset,
        size: s.size,
        link: s.link,
        entsize: s.entsize,
      });
    }
  }

  const namedSectionsUsable = sectionHeadersPresent && shstrtabReadable;
  const text = sections.find((s) => s.name === ".text");
  const hasText = Boolean(text && text.size > 0);
  const textBytes = hasText ? text!.size : null;

  const symtab = sections.find((s) => s.name === ".symtab" || s.type === SHT_SYMTAB);
  const dynsymSec = sections.find((s) => s.name === ".dynsym" || s.type === SHT_DYNSYM);
  const dynstrSec = sections.find((s) => s.name === ".dynstr");
  const dynamicSec = sections.find((s) => s.name === ".dynamic" || s.type === SHT_DYNAMIC);

  const symEnt = is64 ? 24 : 16;
  let symtabCount = 0;
  if (symtab && (symtab.entsize || symEnt) > 0) {
    const entsize = symtab.entsize || symEnt;
    symtabCount = Math.floor(symtab.size / entsize);
  }
  let hygiene: SymtabHygiene = "unknown";
  if (namedSectionsUsable) {
    hygiene = "stripped_clean";
    if (symtab) {
      hygiene = symtabCount <= SYMTAB_RESIDUAL_MAX ? "residual_stub" : "retained_symtab";
    }
  }

  if (dynamicSec) {
    dynamicOff = dynamicSec.offset;
    dynamicSize = dynamicSec.size;
  }

  const dtNeeded: string[] = [];
  let dynstr = Buffer.alloc(0);
  let dynsymOff: number | null = dynsymSec ? dynsymSec.offset : null;
  let dynsymSize = dynsymSec ? dynsymSec.size : 0;
  let dynsymEnt = dynsymSec?.entsize || symEnt;
  let hashVaddr: number | null = null;
  let gnuHashVaddr: number | null = null;

  if (dynstrSec && dynstrSec.offset + dynstrSec.size <= source.size) {
    dynstr = source.read(dynstrSec.offset, dynstrSec.size);
  }

  if (dynamicOff !== null && dynamicSize > 0 && dynamicOff + dynamicSize <= source.size) {
    const dyn = source.read(dynamicOff, dynamicSize);
    const ent = is64 ? 16 : 8;
    const neededOffsets: number[] = [];
    let strtabVaddr: number | null = null;
    let strsz = 0;
    let symtabVaddr: number | null = null;
    let syment = dynsymEnt;
    for (let p = 0; p + ent <= dyn.length; p += ent) {
      const tag = is64 ? Number(dyn.readBigInt64LE(p)) : dyn.readInt32LE(p);
      const val = is64 ? safeNumber(dyn.readBigUInt64LE(p + 8), "d_val") : dyn.readUInt32LE(p + 4);
      if (tag === DT_NULL) break;
      if (tag === DT_NEEDED) neededOffsets.push(val);
      if (tag === DT_HASH) hashVaddr = val;
      if (tag === DT_GNU_HASH) gnuHashVaddr = val;
      if (tag === DT_STRTAB) strtabVaddr = val;
      if (tag === DT_STRSZ) strsz = val;
      if (tag === DT_SYMTAB) symtabVaddr = val;
      if (tag === DT_SYMENT) syment = val;
    }
    if (dynstr.length === 0 && strtabVaddr !== null) {
      const strOff = vaddrToOffset(loads, strtabVaddr);
      if (strOff !== null && strsz > 0 && strOff + strsz <= source.size) {
        dynstr = source.read(strOff, strsz);
      }
    }
    for (const off of neededOffsets) {
      const name = cstring(dynstr, off);
      if (name) dtNeeded.push(name);
    }
    if (dynsymOff === null && symtabVaddr !== null) {
      dynsymOff = vaddrToOffset(loads, symtabVaddr);
      dynsymEnt = syment || symEnt;
    }
  }

  const definedExports: string[] = [];
  const javaDefined: string[] = [];
  const javaUndefined: string[] = [];
  let jniOnLoad = false;
  let dynsymCount = 0;
  let dynsymCountKnown = false;

  if (dynsymOff !== null && dynsymEnt > 0) {
    if (dynsymSize > 0) {
      dynsymCount = Math.floor(dynsymSize / dynsymEnt);
      dynsymCountKnown = true;
    } else {
      let derived: number | null = null;
      if (hashVaddr !== null) {
        const hashOff = vaddrToOffset(loads, hashVaddr);
        if (hashOff !== null) {
          derived = dynsymCountFromSysvHash(source, hashOff);
        }
      }
      if (derived === null && gnuHashVaddr !== null) {
        const gnuOff = vaddrToOffset(loads, gnuHashVaddr);
        if (gnuOff !== null) {
          derived = dynsymCountFromGnuHash(source, gnuOff, is64);
        }
      }
      if (derived !== null) {
        dynsymCount = derived;
        dynsymCountKnown = true;
        dynsymSize = derived * dynsymEnt;
      }
    }
    if (dynsymCountKnown) {
      for (let i = 0; i < dynsymCount; i++) {
        const off = dynsymOff + i * dynsymEnt;
        if (off + (is64 ? 24 : 16) > source.size) {
          break;
        }
        const stName = readU32(source, off);
        const stInfo = source.read(off + (is64 ? 4 : 12), 1)[0] ?? 0;
        const stShndx = readU16(source, off + (is64 ? 6 : 14));
        const bind = stInfo >> 4;
        const typ = stInfo & 0xf;
        const rawName = stripVersion(cstring(dynstr, stName));
        if (!rawName) continue;
        const defined = stShndx !== SHN_UNDEF;
        const isFunc = typ === STT_FUNC || typ === STT_GNU_IFUNC;
        const isExportBind = bind === STB_GLOBAL || bind === STB_WEAK;
        if (rawName.startsWith("Java_")) {
          if (defined && isFunc && isExportBind) {
            javaDefined.push(rawName);
          } else if (!defined) {
            javaUndefined.push(rawName);
          }
        }
        if (defined && isFunc && isExportBind) {
          definedExports.push(rawName);
          if (rawName === "JNI_OnLoad") {
            jniOnLoad = true;
          }
        }
      }
    }
  }

  let density: number | "unknown" = "unknown";
  if (hasText && textBytes && textBytes > 0) {
    density = javaDefined.length / (textBytes / (1024 * 1024));
  }

  let abiMatch: boolean | null = null;
  if (abi && ABI_EXPECT[abi]) {
    const exp = ABI_EXPECT[abi]!;
    abiMatch = exp.class === (is64 ? 64 : 32) && exp.machine === machine;
  }

  const gnuDebug = sections.find((s) => s.name === ".gnu_debugdata");
  const packerMarkers = scanPackerMarkers(source, sections);
  const superpackMarkers = scanSuperpackMarkers(source, definedExports);
  const highEntropyNonstandard: string[] = [];
  let textEntropy: number | null = null;
  if (text && text.size > 0 && text.offset + text.size <= source.size) {
    textEntropy = roundEntropy(shannonEntropySource(source, text.offset, text.size));
  }

  let execEntropy: number | null = null;
  let maxLoadEntropy: number | null = null;
  let maxNoteOrNonLoadEntropy: number | null = null;
  const encryptionEvidence: string[] = [];
  let hasRwx = false;
  let execHighEntropy = false;
  let noteHighEntropy = false;
  for (const load of loads) {
    if (load.readable && load.writable && load.executable) {
      hasRwx = true;
    }
    if (load.filesz <= 0 || load.offset < 0 || load.offset + load.filesz > source.size) {
      continue;
    }
    const entropy = roundEntropy(shannonEntropySource(source, load.offset, load.filesz));
    load.entropy = entropy;
    const overlapsDebug =
      gnuDebug !== undefined &&
      rangesOverlap(load.offset, load.filesz, gnuDebug.offset, gnuDebug.size);
    if (!overlapsDebug) {
      if (maxLoadEntropy === null || entropy > maxLoadEntropy) {
        maxLoadEntropy = entropy;
      }
    }
    if (load.executable) {
      if (execEntropy === null || entropy > execEntropy) {
        execEntropy = entropy;
      }
      if (entropy >= ELF_EXEC_ENTROPY_THRESHOLD && load.filesz >= ELF_EXEC_ENTROPY_MIN_BYTES) {
        execHighEntropy = true;
      }
    }
  }

  for (const segment of nonLoadSegments) {
    if (segment.filesz < ELF_NOTE_ENTROPY_MIN_BYTES || segment.offset < 0 || segment.offset + segment.filesz > source.size) {
      continue;
    }
    const entropy = roundEntropy(shannonEntropySource(source, segment.offset, segment.filesz));
    if (maxNoteOrNonLoadEntropy === null || entropy > maxNoteOrNonLoadEntropy) {
      maxNoteOrNonLoadEntropy = entropy;
    }
    if (entropy >= ELF_NOTE_ENTROPY_THRESHOLD) {
      noteHighEntropy = true;
      const label = segment.type === PT_NOTE ? "high_entropy_pt_note_payload" : "high_entropy_non_load_payload";
      encryptionEvidence.push(
        `${label}: p_type=${segment.type} p_filesz=${segment.filesz} entropy=${entropy.toFixed(4)}`,
      );
    }
  }

  const execOrTextNormal =
    (textEntropy === null || textEntropy < ELF_EXEC_ENTROPY_THRESHOLD) &&
    (execEntropy === null || execEntropy < ELF_EXEC_ENTROPY_THRESHOLD);

  if (namedSectionsUsable) {
    for (const section of sections) {
      if (!section.name || isStandardElfSection(section.name)) {
        continue;
      }
      if (section.size < ELF_EXEC_ENTROPY_MIN_BYTES || section.offset + section.size > source.size) {
        continue;
      }
      const entropy = shannonEntropySource(source, section.offset, section.size);
      if (entropy >= ELF_SECTION_ENTROPY_THRESHOLD) {
        if (isGoRuntimeSection(section.name) && execOrTextNormal) {
          continue;
        }
        highEntropyNonstandard.push(section.name);
      }
    }
  }

  const textHighEntropy =
    textEntropy !== null && text !== undefined && text.size >= ELF_EXEC_ENTROPY_MIN_BYTES && textEntropy >= ELF_EXEC_ENTROPY_THRESHOLD;
  const superpackCarrier = superpackMarkers.length > 0;
  if (superpackCarrier) {
    noteHighEntropy = false;
    encryptionEvidence.length = 0;
  }

  const suspectedEncryptedOrPacked =
    execHighEntropy ||
    textHighEntropy ||
    highEntropyNonstandard.length > 0 ||
    packerMarkers.length > 0 ||
    noteHighEntropy;

  return {
    class: is64 ? 64 : 32,
    machine,
    type,
    abi,
    abi_match: abiMatch,
    loads,
    pt_load_16kb: ptLoad,
    text_bytes: textBytes,
    has_text: hasText,
    section_headers_present: namedSectionsUsable,
    symtab_hygiene: hygiene,
    symtab_count: namedSectionsUsable ? symtabCount : 0,
    dynsym_count: dynsymCount,
    dynsym_count_known: dynsymCountKnown,
    dt_needed: dtNeeded,
    jni_onload: jniOnLoad,
    java_exports_defined: javaDefined,
    java_exports_undefined: javaUndefined,
    defined_exports: definedExports,
    jni_density_per_mib_text: density,
    e_shnum: shnum,
    shstrtab_present: shstrtabReadable,
    exec_entropy: execEntropy,
    text_entropy: textEntropy,
    max_load_segment_entropy: maxLoadEntropy,
    max_note_or_non_load_entropy: maxNoteOrNonLoadEntropy,
    has_rwx_load_segment: hasRwx,
    suspected_encrypted_or_packed: suspectedEncryptedOrPacked,
    packer_markers: packerMarkers,
    high_entropy_nonstandard_sections: highEntropyNonstandard,
    encryption_evidence: encryptionEvidence,
    superpack_markers: superpackMarkers,
  };
}

function rangesOverlap(aOff: number, aSize: number, bOff: number, bSize: number): boolean {
  if (aSize <= 0 || bSize <= 0) {
    return false;
  }
  return aOff < bOff + bSize && bOff < aOff + aSize;
}

function isStandardElfSection(name: string): boolean {
  if (
    name === ".text" ||
    name === ".rodata" ||
    name === ".data" ||
    name === ".bss" ||
    name === ".dynsym" ||
    name === ".dynstr" ||
    name === ".hash" ||
    name === ".gnu.hash" ||
    name === ".dynamic" ||
    name === ".plt" ||
    name === ".got" ||
    name === ".got.plt" ||
    name === ".init" ||
    name === ".fini" ||
    name === ".init_array" ||
    name === ".fini_array" ||
    name === ".preinit_array" ||
    name === ".comment" ||
    name === ".interp" ||
    name === ".symtab" ||
    name === ".strtab" ||
    name === ".shstrtab" ||
    name === ".tbss" ||
    name === ".tdata" ||
    name === ".gnu_debugdata" ||
    name === ".eh_frame" ||
    name === ".eh_frame_hdr" ||
    name === ".gcc_except_table" ||
    name === ".ARM.exidx" ||
    name === ".ARM.extab" ||
    name === ".ARM.attributes" ||
    name === ".note.gnu.build-id" ||
    name === ".note.android.ident" ||
    name === ".rela.dyn" ||
    name === ".rela.plt" ||
    name === ".rel.dyn" ||
    name === ".rel.plt" ||
    name === ".relr.dyn" ||
    isGoRuntimeSection(name)
  ) {
    return true;
  }
  return (
    name.startsWith(".debug") ||
    name.startsWith(".note") ||
    name.startsWith(".gnu.version") ||
    name.startsWith(".rela.") ||
    name.startsWith(".rel.") ||
    name.startsWith(".plt.") ||
    name.startsWith(".got.")
  );
}

function isGoRuntimeSection(name: string): boolean {
  return (
    name === ".noptrdata" ||
    name === ".noptrbss" ||
    name === ".gopclntab" ||
    name === ".go.buildinfo" ||
    name === ".go.typelink" ||
    name === ".go.itablink" ||
    name === ".gosymtab" ||
    name === ".go.fuzzcntrs" ||
    name === ".go.fuzzcounters"
  );
}

function scanSuperpackMarkers(source: ByteSource, definedExports: string[]): string[] {
  const found = new Set<string>();
  for (const name of ["_superpack_archive_start", "_superpack_archive_end", "_superpack_archive_size"]) {
    if (definedExports.includes(name)) {
      found.add(name);
    }
  }
  const scan = Math.min(source.size, 1024 * 1024);
  if (scan > 0) {
    const text = source.read(0, scan).toString("latin1");
    for (const name of ["_superpack_archive_start", "_superpack_archive_end", "_superpack_archive_size"]) {
      if (text.includes(name)) {
        found.add(name);
      }
    }
  }
  return [...found].sort();
}

function scanPackerMarkers(
  source: ByteSource,
  sections: Array<{ name: string }>,
): string[] {
  const found = new Set<string>();
  for (const section of sections) {
    if (section.name === "UPX0" || section.name === "UPX1" || section.name === "UPX2" || section.name.includes("UPX!")) {
      found.add(section.name);
    }
  }
  const scan = Math.min(source.size, 1024 * 1024);
  if (scan > 0) {
    const buf = source.read(0, scan);
    const text = buf.toString("latin1");
    if (text.includes("UPX!")) found.add("UPX!");
    if (text.includes("UPX0")) found.add("UPX0");
    if (text.includes("UPX1")) found.add("UPX1");
  }
  return [...found].sort();
}
