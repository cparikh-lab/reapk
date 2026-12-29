import { createHash } from "node:crypto";
import { canonicalBytes } from "./canonical.js";

export function sha256Hex(data: Buffer | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hashCanonical(value: unknown): string {
  return sha256Hex(canonicalBytes(value));
}

export function observationId(metric: string, subjectKind: string, subjectId: string): string {
  const digest = sha256Hex(`${metric}\0${subjectKind}\0${subjectId}`);
  return `obs_${digest.slice(0, 16)}`;
}
