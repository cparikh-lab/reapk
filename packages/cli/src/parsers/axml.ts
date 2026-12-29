import { IoError, u16le, u32le } from "../io.js";

const RES_STRING_POOL_TYPE = 0x0001;
const RES_XML_TYPE = 0x0003;
const RES_XML_RESOURCE_MAP_TYPE = 0x0180;
const RES_XML_START_ELEMENT_TYPE = 0x0102;
const UTF8_FLAG = 1 << 8;

const RES_VERSION_CODE = 0x0101021b;
const RES_VERSION_NAME = 0x0101021c;
const RES_MIN_SDK = 0x0101020c;
const RES_TARGET_SDK = 0x01010270;
const RES_EXTRACT_NATIVE_LIBS = 0x010104ea;
const RES_NAME = 0x01010003;

const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_HEX = 0x11;
const TYPE_INT_BOOLEAN = 0x12;

export interface ManifestInfo {
  package_name: string | null;
  version_name: string | null;
  version_code: number | null;
  min_sdk: number | null;
  target_sdk: number | null;
  extract_native_libs: boolean | null;
  split_name: string | null;
  is_split_apk: boolean;
  leanback: boolean;
  live_tv: boolean;
  leanback_launcher: boolean;
  application_name: string | null;
}

export class AxmlError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "AxmlError";
  }
}

function decodeUtf16Length(buf: Buffer, offset: number): { length: number; next: number } {
  let len = u16le(buf, offset);
  let next = offset + 2;
  if ((len & 0x8000) !== 0) {
    len = ((len & 0x7fff) << 16) | u16le(buf, next);
    next += 2;
  }
  return { length: len, next };
}

function decodeUtf8Length(buf: Buffer, offset: number): { length: number; next: number } {
  let len = buf[offset] ?? 0;
  let next = offset + 1;
  if ((len & 0x80) !== 0) {
    len = ((len & 0x7f) << 8) | (buf[next] ?? 0);
    next += 1;
  }
  return { length: len, next };
}

function parseStringPool(buf: Buffer, offset: number): { strings: string[]; size: number } {
  if (offset + 28 > buf.length) {
    throw new AxmlError("truncated string pool");
  }
  const headerSize = u16le(buf, offset + 2);
  const size = u32le(buf, offset + 4);
  const stringCount = u32le(buf, offset + 8);
  const flags = u32le(buf, offset + 16);
  const stringsStart = u32le(buf, offset + 20);
  if (size < headerSize || offset + size > buf.length) {
    throw new AxmlError("invalid string pool size");
  }
  const utf8 = (flags & UTF8_FLAG) !== 0;
  const strings: string[] = [];
  for (let i = 0; i < stringCount; i++) {
    const strOff = u32le(buf, offset + 28 + i * 4);
    let p = offset + stringsStart + strOff;
    if (p >= buf.length) {
      throw new AxmlError("string offset out of range");
    }
    if (utf8) {
      const chars = decodeUtf8Length(buf, p);
      const bytes = decodeUtf8Length(buf, chars.next);
      const start = bytes.next;
      const end = start + bytes.length;
      if (end > buf.length) {
        throw new AxmlError("truncated UTF-8 string");
      }
      strings.push(buf.subarray(start, end).toString("utf8"));
    } else {
      const chars = decodeUtf16Length(buf, p);
      const start = chars.next;
      const end = start + chars.length * 2;
      if (end > buf.length) {
        throw new AxmlError("truncated UTF-16 string");
      }
      strings.push(buf.subarray(start, end).toString("utf16le"));
    }
  }
  return { strings, size };
}

function stringAt(strings: string[], index: number): string | null {
  if (index < 0 || index >= strings.length) {
    return null;
  }
  return strings[index] ?? null;
}

function typedValue(
  strings: string[],
  rawIndex: number,
  dataType: number,
  data: number,
): string | number | boolean | null {
  if (dataType === TYPE_STRING) {
    return stringAt(strings, data) ?? stringAt(strings, rawIndex);
  }
  if (dataType === TYPE_INT_BOOLEAN) {
    return data !== 0;
  }
  if (dataType === TYPE_INT_DEC || dataType === TYPE_INT_HEX) {
    return data | 0;
  }
  if (rawIndex !== 0xffffffff) {
    return stringAt(strings, rawIndex);
  }
  return data;
}

export function parseAndroidManifest(buf: Buffer): ManifestInfo {
  if (buf.length < 8) {
    throw new AxmlError("manifest too small");
  }
  const type = u16le(buf, 0);
  if (type !== RES_XML_TYPE) {
    throw new AxmlError("not a binary Android XML document");
  }
  const fileSize = u32le(buf, 4);
  if (fileSize > buf.length) {
    throw new AxmlError("manifest size exceeds buffer");
  }

  let offset = u16le(buf, 2);
  if (offset < 8) {
    offset = 8;
  }

  let strings: string[] = [];
  let resourceMap: number[] = [];
  const info: ManifestInfo = {
    package_name: null,
    version_name: null,
    version_code: null,
    min_sdk: null,
    target_sdk: null,
    extract_native_libs: null,
    split_name: null,
    is_split_apk: false,
    leanback: false,
    live_tv: false,
    leanback_launcher: false,
    application_name: null,
  };

  while (offset + 8 <= buf.length && offset < fileSize) {
    const chunkType = u16le(buf, offset);
    const headerSize = u16le(buf, offset + 2);
    const chunkSize = u32le(buf, offset + 4);
    if (chunkSize < 8 || offset + chunkSize > buf.length) {
      throw new AxmlError("invalid XML chunk size");
    }
    if (chunkType === RES_STRING_POOL_TYPE) {
      strings = parseStringPool(buf, offset).strings;
    } else if (chunkType === RES_XML_RESOURCE_MAP_TYPE) {
      const count = Math.floor((chunkSize - headerSize) / 4);
      resourceMap = [];
      for (let i = 0; i < count; i++) {
        resourceMap.push(u32le(buf, offset + headerSize + i * 4));
      }
    } else if (chunkType === RES_XML_START_ELEMENT_TYPE) {
      if (chunkSize < 36) {
        throw new AxmlError("truncated start element");
      }
      const nameIdx = u32le(buf, offset + 20);
      const attrStart = u16le(buf, offset + 24);
      const attrSize = u16le(buf, offset + 26);
      const attrCount = u16le(buf, offset + 28);
      const elemName = stringAt(strings, nameIdx) ?? "";
      const attrBase = offset + 16 + attrStart;
      for (let i = 0; i < attrCount; i++) {
        const aoff = attrBase + i * (attrSize || 20);
        if (aoff + 20 > offset + chunkSize) {
          throw new AxmlError("truncated attribute");
        }
        const attrNameIdx = u32le(buf, aoff + 4);
        const rawIndex = u32le(buf, aoff + 8);
        const dataType = buf[aoff + 15] ?? 0;
        const data = u32le(buf, aoff + 16);
        const attrName = stringAt(strings, attrNameIdx) ?? "";
        const resId = attrNameIdx < resourceMap.length ? resourceMap[attrNameIdx] ?? 0 : 0;
        const value = typedValue(strings, rawIndex, dataType, data);

        if (elemName === "manifest") {
          if (attrName === "package" && typeof value === "string") {
            info.package_name = value;
          }
          if ((resId === RES_VERSION_NAME || attrName === "versionName") && value !== null) {
            info.version_name = String(value);
          }
          if ((resId === RES_VERSION_CODE || attrName === "versionCode") && typeof value === "number") {
            info.version_code = value;
          }
          if (attrName === "split" && typeof value === "string" && value.length > 0) {
            info.split_name = value;
            info.is_split_apk = true;
          }
        }
        if (elemName === "uses-sdk") {
          if ((resId === RES_MIN_SDK || attrName === "minSdkVersion") && typeof value === "number") {
            info.min_sdk = value;
          }
          if ((resId === RES_TARGET_SDK || attrName === "targetSdkVersion") && typeof value === "number") {
            info.target_sdk = value;
          }
        }
        if (elemName === "application") {
          if (resId === RES_EXTRACT_NATIVE_LIBS || attrName === "extractNativeLibs") {
            if (typeof value === "boolean") {
              info.extract_native_libs = value;
            } else if (typeof value === "string") {
              if (value === "true") info.extract_native_libs = true;
              if (value === "false") info.extract_native_libs = false;
            }
          }
          if ((resId === RES_NAME || attrName === "name") && typeof value === "string" && value.length > 0) {
            info.application_name = value;
          }
        }
        if (elemName === "uses-feature" && (resId === RES_NAME || attrName === "name") && typeof value === "string") {
          if (value === "android.software.leanback") info.leanback = true;
          if (value === "android.software.live_tv") info.live_tv = true;
        }
        if (
          (elemName === "category" || elemName === "action") &&
          (resId === RES_NAME || attrName === "name") &&
          typeof value === "string" &&
          value === "android.intent.category.LEANBACK_LAUNCHER"
        ) {
          info.leanback_launcher = true;
        }
      }
    }
    offset += chunkSize;
  }

  return info;
}

export { IoError };
