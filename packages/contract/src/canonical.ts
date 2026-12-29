/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 * Object keys are sorted by UTF-16 code units. Numbers use ECMAScript NumberToString
 * via JSON.stringify. Non-finite numbers are rejected.
 */

export function canonicalize(value: unknown): string {
  return serialize(value);
}

function serialize(value: unknown): string {
  if (value === null) {
    return "null";
  }
  const t = typeof value;
  if (t === "boolean") {
    return value ? "true" : "false";
  }
  if (t === "number") {
    const n = value as number;
    if (!Number.isFinite(n)) {
      throw new Error("RFC 8785 rejects non-finite numbers");
    }
    return JSON.stringify(n);
  }
  if (t === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serialize(item)).join(",")}]`;
  }
  if (t === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const key of keys) {
      const child = obj[key];
      if (child === undefined) {
        continue;
      }
      parts.push(`${JSON.stringify(key)}:${serialize(child)}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`RFC 8785 cannot serialize type ${t}`);
}

export function canonicalBytes(value: unknown): Buffer {
  return Buffer.from(canonicalize(value), "utf8");
}
