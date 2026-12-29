#!/usr/bin/env node
import { readFileSync, writeFileSync } from "node:fs";
import {
  asPolicy,
  canonicalize,
  hashCanonical,
  inspectLegacyBenchmarks,
  isLegacyBenchmarks,
  validateAtlasSnapshot,
  validateEvidence,
  validateGateReport,
  validatePolicy,
  type EvidenceV2,
} from "../../contract/src/index.js";
import { buildAtlas, verifyAtlas } from "./atlas.js";
import { diffEvidence } from "./diff.js";
import { evaluatePolicy, policyExitCode } from "./gates.js";
import { inspectApk, inspectSummary, obfuscationView, queryEvidence } from "./inspect.js";
import { DEFAULT_LIMITS } from "./limits.js";
import { ZipError } from "./parsers/zip.js";
import { AxmlError } from "./parsers/axml.js";
import { DexError } from "./parsers/dex.js";
import { ElfError } from "./parsers/elf.js";
import { IoError } from "./io.js";

const EXIT_OK = 0;
const EXIT_INVALID = 1;
const EXIT_USAGE = 2;
const EXIT_POLICY = 3;
const EXIT_UNKNOWN = 4;

function stderr(message: string): void {
  process.stderr.write(`${message}\n`);
}

function stdoutJson(value: unknown): void {
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function usageText(): string {
  return `reapk 0.1.0
Usage:
  reapk inspect <apk> [--base <base.apk>] [--summary]
  reapk query <apk|evidence.json> --layer <layer> [--metric <metric>] [--base <base.apk>]
  reapk query <apk|evidence.json> --view obfuscation [--base <base.apk>]
  reapk validate <evidence.json>
  reapk gate <evidence.json|apk> --policy <policy.json> [--base <base.apk>]
  reapk diff <a.json> <b.json>
  reapk atlas build --output <snapshot.json> <evidence.json...>
  reapk atlas verify <snapshot.json>
  reapk legacy-inspect <rea_apk_benchmarks.json>

Exit codes: 0 success, 1 invalid input/evidence, 2 usage error, 3 policy failure, 4 unresolved required check.
Data is written to stdout. Diagnostics are written to stderr.`;
}

function usage(): never {
  stderr(usageText());
  process.exit(EXIT_USAGE);
}

function readJson(path: string): unknown {
  try {
    return JSON.parse(readFileSync(path, "utf8")) as unknown;
  } catch (err) {
    stderr(`failed to read JSON ${path}: ${err instanceof Error ? err.message : "error"}`);
    process.exit(EXIT_INVALID);
  }
}

function parseFlag(args: string[], name: string): string | undefined {
  const idx = args.indexOf(name);
  if (idx === -1) return undefined;
  const value = args[idx + 1];
  if (!value || value.startsWith("--")) {
    stderr(`missing value for ${name}`);
    process.exit(EXIT_USAGE);
  }
  return value;
}

function failInvalid(err: unknown): never {
  const message = err instanceof Error ? err.message : String(err);
  stderr(message);
  process.exit(EXIT_INVALID);
}

function inspectOptions(args: string[]): { baseApk?: string } {
  const baseApk = parseFlag(args, "--base");
  return baseApk ? { baseApk } : {};
}

function looksLikeJsonPath(path: string): boolean {
  return path.endsWith(".json");
}

function loadEvidenceOrInspect(target: string, args: string[]): EvidenceV2 {
  if (looksLikeJsonPath(target)) {
    if (parseFlag(args, "--base")) {
      stderr("--base requires an APK target");
      process.exit(EXIT_USAGE);
    }
    const raw = readJson(target);
    const valid = validateEvidence(raw);
    if (!valid.ok) {
      stderr(valid.issues.map((i) => `${i.path}: ${i.message}`).join("\n"));
      process.exit(EXIT_INVALID);
    }
    return raw as EvidenceV2;
  }
  return inspectApk(target, DEFAULT_LIMITS, inspectOptions(args));
}

function cmdInspect(args: string[]): void {
  const apk = args[0];
  if (!apk || apk.startsWith("--")) usage();
  try {
    const evidence = inspectApk(apk, DEFAULT_LIMITS, inspectOptions(args));
    if (args.includes("--summary")) {
      stdoutJson(inspectSummary(evidence));
      return;
    }
    stdoutJson(evidence);
  } catch (err) {
    failInvalid(err);
  }
}

function cmdQuery(args: string[]): void {
  const target = args[0];
  const layer = parseFlag(args, "--layer");
  const metric = parseFlag(args, "--metric");
  const view = parseFlag(args, "--view");
  if (!target || target.startsWith("--") || (!layer && !view)) usage();
  if (view && view !== "obfuscation") {
    stderr(`unknown view ${view}`);
    process.exit(EXIT_USAGE);
  }
  const allowed = ["zip", "manifest", "dex", "elf", "containers", "obfuscation"];
  if (layer && !allowed.includes(layer)) {
    stderr(`unknown layer ${layer}`);
    process.exit(EXIT_USAGE);
  }
  try {
    const evidence = loadEvidenceOrInspect(target, args);
    if (view === "obfuscation") {
      stdoutJson(obfuscationView(evidence));
      return;
    }
    const result = queryEvidence(evidence, layer, metric);
    stdoutJson({
      schema: evidence.schema,
      target: evidence.target,
      layer,
      metric: metric ?? null,
      observations: result.observations,
      limitations: result.limitations,
    });
  } catch (err) {
    failInvalid(err);
  }
}

function cmdValidate(path: string | undefined): void {
  if (!path) usage();
  const raw = readJson(path);
  if (isLegacyBenchmarks(raw)) {
    stderr("legacy Python evidence_v2 baseline is not reapk.evidence/2.0");
    stdoutJson(inspectLegacyBenchmarks(raw));
    process.exit(EXIT_INVALID);
  }
  const ev = validateEvidence(raw);
  if (ev.ok) {
    stdoutJson({ ok: true, schema: "reapk.evidence/2.0", sha256: hashCanonical(raw) });
    return;
  }
  const pol = validatePolicy(raw);
  if (pol.ok) {
    stdoutJson({ ok: true, schema: "reapk.policy/1.0", sha256: hashCanonical(raw) });
    return;
  }
  const gate = validateGateReport(raw);
  if (gate.ok) {
    stdoutJson({ ok: true, schema: "reapk.gate-report/1.0", sha256: hashCanonical(raw) });
    return;
  }
  const atlas = validateAtlasSnapshot(raw);
  if (atlas.ok) {
    stdoutJson({ ok: true, schema: "reapk.atlas-snapshot/1.0", sha256: hashCanonical(raw) });
    return;
  }
  stderr(ev.issues.map((i) => `${i.path}: ${i.message}`).join("\n"));
  process.exit(EXIT_INVALID);
}

function cmdGate(args: string[]): void {
  const target = args[0];
  const policyPath = parseFlag(args, "--policy");
  const baseApk = parseFlag(args, "--base");
  if (!target || target.startsWith("--") || !policyPath) usage();
  const policyRaw = readJson(policyPath);
  const policyValid = validatePolicy(policyRaw);
  if (!policyValid.ok) {
    stderr(policyValid.issues.map((i) => `${i.path}: ${i.message}`).join("\n"));
    process.exit(EXIT_INVALID);
  }
  let evidenceRaw: unknown;
  if (looksLikeJsonPath(target)) {
    if (baseApk) {
      stderr("--base requires an APK target for gate");
      process.exit(EXIT_USAGE);
    }
    evidenceRaw = readJson(target);
  } else {
    try {
      evidenceRaw = inspectApk(target, DEFAULT_LIMITS, baseApk ? { baseApk } : {});
    } catch (err) {
      failInvalid(err);
    }
  }
  const evidenceValid = validateEvidence(evidenceRaw);
  if (!evidenceValid.ok) {
    stderr(evidenceValid.issues.map((i) => `${i.path}: ${i.message}`).join("\n"));
    process.exit(EXIT_INVALID);
  }
  const policy = asPolicy(policyRaw);
  const report = evaluatePolicy(evidenceRaw, policy);
  stdoutJson(report);
  const code = policyExitCode(report, policy);
  if (code !== 0) {
    process.exit(code);
  }
}

function cmdDiff(a: string | undefined, b: string | undefined): void {
  if (!a || !b) usage();
  const leftRaw = readJson(a);
  const rightRaw = readJson(b);
  const leftOk = validateEvidence(leftRaw);
  const rightOk = validateEvidence(rightRaw);
  if (!leftOk.ok || !rightOk.ok) {
    stderr("diff requires two valid reapk.evidence/2.0 records");
    process.exit(EXIT_INVALID);
  }
  const left = leftRaw as EvidenceV2;
  const right = rightRaw as EvidenceV2;
  stdoutJson(diffEvidence(left, right, hashCanonical(left), hashCanonical(right)));
}

function cmdAtlas(args: string[]): void {
  const sub = args[0];
  if (sub === "build") {
    const output = parseFlag(args, "--output") ?? parseFlag(args, "-o");
    const files = args.slice(1).filter((a, i, arr) => {
      if (a === "--output" || a === "-o") return false;
      if (i > 0 && (arr[i - 1] === "--output" || arr[i - 1] === "-o")) return false;
      return !a.startsWith("--");
    });
    if (!output || files.length === 0) usage();
    try {
      const snapshot = buildAtlas(files);
      writeFileSync(output, `${JSON.stringify(snapshot, null, 2)}\n`, "utf8");
      stdoutJson(snapshot);
    } catch (err) {
      failInvalid(err);
    }
    return;
  }
  if (sub === "verify") {
    const snapshot = args[1];
    if (!snapshot) usage();
    try {
      const result = verifyAtlas(snapshot);
      stdoutJson(result);
      if (!result.ok) {
        stderr(result.failures.join("\n"));
        process.exit(EXIT_INVALID);
      }
    } catch (err) {
      failInvalid(err);
    }
    return;
  }
  usage();
}

function cmdLegacy(path: string | undefined): void {
  if (!path) usage();
  const raw = readJson(path);
  try {
    stdoutJson(inspectLegacyBenchmarks(raw));
  } catch (err) {
    failInvalid(err);
  }
}

function main(argv: string[]): void {
  const args = argv.slice(2);
  const cmd = args[0];
  if (cmd === "--help" || cmd === "-h") {
    stderr(usageText());
    process.exit(EXIT_OK);
  }
  if (!cmd) {
    usage();
  }
  if (cmd === "inspect") {
    cmdInspect(args.slice(1));
    return;
  }
  if (cmd === "query") {
    cmdQuery(args.slice(1));
    return;
  }
  if (cmd === "validate") {
    cmdValidate(args[1]);
    return;
  }
  if (cmd === "gate") {
    cmdGate(args.slice(1));
    return;
  }
  if (cmd === "diff") {
    cmdDiff(args[1], args[2]);
    return;
  }
  if (cmd === "atlas") {
    cmdAtlas(args.slice(1));
    return;
  }
  if (cmd === "legacy-inspect") {
    cmdLegacy(args[1]);
    return;
  }
  if (cmd === "canonicalize") {
    const path = args[1];
    if (!path) usage();
    const raw = readJson(path);
    process.stdout.write(`${canonicalize(raw)}\n`);
    return;
  }
  stderr(`unknown command ${cmd}`);
  process.exit(EXIT_USAGE);
}

try {
  main(process.argv);
} catch (err) {
  if (
    err instanceof ZipError ||
    err instanceof AxmlError ||
    err instanceof DexError ||
    err instanceof ElfError ||
    err instanceof IoError
  ) {
    failInvalid(err);
  }
  stderr(err instanceof Error ? err.message : String(err));
  process.exit(EXIT_INVALID);
}
