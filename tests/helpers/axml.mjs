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

function encodeUtf16String(str) {
  const chars = Buffer.from(str, "utf16le");
  return Buffer.concat([u16(str.length), chars, u16(0)]);
}

function stringPool(strings) {
  const encoded = strings.map(encodeUtf16String);
  const offsets = [];
  let cursor = 0;
  for (const item of encoded) {
    offsets.push(cursor);
    cursor += item.length;
  }
  const stringsBlob = Buffer.concat(encoded);
  const pad = (4 - (stringsBlob.length % 4)) % 4;
  const headerSize = 28;
  const stringsStart = headerSize + strings.length * 4;
  const size = stringsStart + stringsBlob.length + pad;
  return Buffer.concat([
    u16(0x0001),
    u16(headerSize),
    u32(size),
    u32(strings.length),
    u32(0),
    u32(0),
    u32(stringsStart),
    u32(0),
    ...offsets.map(u32),
    stringsBlob,
    Buffer.alloc(pad),
  ]);
}

function resourceMap(ids) {
  const headerSize = 8;
  const size = headerSize + ids.length * 4;
  return Buffer.concat([u16(0x0180), u16(headerSize), u32(size), ...ids.map(u32)]);
}

function startElement(nameIdx, attrs) {
  const attrSize = 20;
  const headerSize = 16;
  const attrStart = 20;
  const chunkSize = 16 + 20 + attrs.length * attrSize;
  const attrBufs = attrs.map((attr) =>
    Buffer.concat([
      u32(0xffffffff),
      u32(attr.nameIdx),
      u32(attr.raw ?? 0xffffffff),
      u16(8),
      Buffer.from([0, attr.type]),
      u32(attr.data >>> 0),
    ]),
  );
  return Buffer.concat([
    u16(0x0102),
    u16(headerSize),
    u32(chunkSize),
    u32(1),
    u32(0xffffffff),
    u32(0xffffffff),
    u32(nameIdx),
    u16(attrStart),
    u16(attrSize),
    u16(attrs.length),
    u16(0),
    u16(0),
    u16(0),
    ...attrBufs,
  ]);
}

function endElement(nameIdx) {
  return Buffer.concat([
    u16(0x0103),
    u16(16),
    u32(24),
    u32(1),
    u32(0xffffffff),
    u32(0xffffffff),
    u32(nameIdx),
  ]);
}

const TYPE_STRING = 0x03;
const TYPE_INT_DEC = 0x10;
const TYPE_INT_BOOLEAN = 0x12;

export function buildManifest(opts = {}) {
  const strings = [
    "manifest",
    "package",
    "versionCode",
    "versionName",
    "uses-sdk",
    "minSdkVersion",
    "targetSdkVersion",
    "application",
    "extractNativeLibs",
    "uses-feature",
    "name",
    "android.software.leanback",
    "android.software.live_tv",
    "activity",
    "intent-filter",
    "category",
    "android.intent.category.LEANBACK_LAUNCHER",
    "split",
    opts.package ?? "com.example.reapk",
    opts.versionName ?? "1.0.0",
    opts.split ?? "",
    opts.applicationName ?? "",
  ];
  const idx = Object.fromEntries(strings.map((s, i) => [s, i]));
  const resourceIds = [
    0,
    0,
    0x0101021b,
    0x0101021c,
    0,
    0x0101020c,
    0x01010270,
    0,
    0x010104ea,
    0,
    0x01010003,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
    0,
  ];

  const chunks = [];
  const manifestAttrs = [
    { nameIdx: idx.package, type: TYPE_STRING, data: idx[opts.package ?? "com.example.reapk"], raw: idx[opts.package ?? "com.example.reapk"] },
    { nameIdx: idx.versionCode, type: TYPE_INT_DEC, data: opts.versionCode ?? 1 },
    { nameIdx: idx.versionName, type: TYPE_STRING, data: idx[opts.versionName ?? "1.0.0"], raw: idx[opts.versionName ?? "1.0.0"] },
  ];
  if (opts.split) {
    manifestAttrs.push({
      nameIdx: idx.split,
      type: TYPE_STRING,
      data: idx[opts.split],
      raw: idx[opts.split],
    });
  }
  chunks.push(startElement(idx.manifest, manifestAttrs));
  chunks.push(
    startElement(idx["uses-sdk"], [
      { nameIdx: idx.minSdkVersion, type: TYPE_INT_DEC, data: opts.minSdk ?? 24 },
      { nameIdx: idx.targetSdkVersion, type: TYPE_INT_DEC, data: opts.targetSdk ?? 35 },
    ]),
  );
  chunks.push(endElement(idx["uses-sdk"]));
  if (opts.leanback) {
    chunks.push(startElement(idx["uses-feature"], [{ nameIdx: idx.name, type: TYPE_STRING, data: idx["android.software.leanback"], raw: idx["android.software.leanback"] }]));
    chunks.push(endElement(idx["uses-feature"]));
  }
  if (opts.liveTv) {
    chunks.push(startElement(idx["uses-feature"], [{ nameIdx: idx.name, type: TYPE_STRING, data: idx["android.software.live_tv"], raw: idx["android.software.live_tv"] }]));
    chunks.push(endElement(idx["uses-feature"]));
  }
  const appAttrs = [];
  if (opts.extractNativeLibs !== undefined && opts.extractNativeLibs !== null) {
    appAttrs.push({
      nameIdx: idx.extractNativeLibs,
      type: TYPE_INT_BOOLEAN,
      data: opts.extractNativeLibs ? 0xffffffff : 0,
    });
  }
  if (opts.applicationName) {
    appAttrs.push({
      nameIdx: idx.name,
      type: TYPE_STRING,
      data: idx[opts.applicationName],
      raw: idx[opts.applicationName],
    });
  }
  chunks.push(startElement(idx.application, appAttrs));
  if (opts.leanbackLauncher) {
    chunks.push(startElement(idx.activity, []));
    chunks.push(startElement(idx["intent-filter"], []));
    chunks.push(
      startElement(idx.category, [
        {
          nameIdx: idx.name,
          type: TYPE_STRING,
          data: idx["android.intent.category.LEANBACK_LAUNCHER"],
          raw: idx["android.intent.category.LEANBACK_LAUNCHER"],
        },
      ]),
    );
    chunks.push(endElement(idx.category));
    chunks.push(endElement(idx["intent-filter"]));
    chunks.push(endElement(idx.activity));
  }
  chunks.push(endElement(idx.application));
  chunks.push(endElement(idx.manifest));

  const pool = stringPool(strings);
  const map = resourceMap(resourceIds);
  const body = Buffer.concat([pool, map, ...chunks]);
  const header = Buffer.concat([u16(0x0003), u16(8), u32(8 + body.length)]);
  return Buffer.concat([header, body]);
}
