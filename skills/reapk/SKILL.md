---
name: reapk
description: Defensive static structural inspection of Android APKs using Evidence v2, the reapk CLI, and cross-layer release gates. Prefer typed evidence over raw unzip or readelf dumps, and always propagate limitations.
---

# reapk

Use this skill when the task is defensive static structural inspection of an Android APK, AAB-derived APK, or an existing Evidence v2 record. Pin these versions:

- CLI and analyzer: `reapk` `0.1.0`
- Evidence schema: `reapk.evidence/2.0`
- Policy schema: `reapk.policy/1.0`
- Gate report schema: `reapk.gate-report/1.0`
- Atlas snapshot schema: `reapk.atlas-snapshot/1.0`

This skill covers packaging, manifest, DEX headers, ELF structure, inferred containers, obfuscation and hardening signals, provenance, and release gates. It does not cover decompilation, source recovery, exploit development, credential extraction, or runtime instrumentation.

## Default workflow

1. Prefer an existing Evidence v2 JSON record when one is already available.
2. If you must inspect an APK, run `reapk inspect <apk>` and keep the JSON record. For a config split that omits `extractNativeLibs`, add `--base <base.apk>`.
3. For a narrow question, run `reapk query <apk> --layer <layer> [--metric <metric>]` or `reapk query <evidence.json> --view obfuscation` instead of dumping the full record into context.
4. Validate records with `reapk validate <evidence.json>` before gating, diffing, or atlas publication.
5. Evaluate release policy with `reapk gate <evidence.json> --policy policies/release-16kb.json`. `reapk gate` also accepts an APK path, and `--base` when the target is a split APK.
6. Always copy `limitations[]` into your answer. A missing limitation is a reporting error.

Do not start with `unzip -l`, `readelf`, `strings`, or `nm` when Evidence v2 or `reapk query` can answer the question. Those raw dumps are a fallback for unfamiliar formats that the current parsers do not model.

## Evidence rules

Treat observations as typed facts:

- `metric` is a stable id such as `dex.file.method_ids` or `elf.library.pt_load_16kb`
- `subject` identifies the APK, manifest, DEX file, library, ABI, or container
- `basis` is `measured` or `derived`
- `unit` may be null

Never convert a legacy Python baseline record into Evidence v2 by rewriting strings. The historical `evidence_v2` arrays in `rea_apk_benchmarks.json` are free-text. Use the contract legacy inspector if you need to read that dataset.

Hashes:

- Root APK SHA-256 and byte length live in `target` and `provenance`
- Analyzer version and config hash live in `provenance.analyzer`
- Entry hashes live in `provenance.entries`
- Gate reports reference `evidence_sha256` and `policy_sha256`
- Atlas snapshots store evidence record SHA-256 values outside the records

Canonical hashes use RFC 8785 JSON. Pretty-printed files are acceptable on disk; hash the parsed object.

## Query layers

`reapk query --layer` accepts:

- `zip`
- `manifest`
- `dex`
- `elf`
- `containers`
- `obfuscation`

Useful metrics are listed in `references/metrics.md`. Gate behavior is listed in `references/gates.md`. CLI details are listed in `references/cli.md`.

## Obfuscation and hardening

`reapk inspect` records `obfuscation.*` observations. Every detected tool cites `evidence[]` and `confidence` of `high`, `medium`, or `low`. Do not name a commercial vendor unless a vendor-specific marker or packer Application stub is present. If hardening signals exist without that marker, report `hardened_or_commercial_obfuscator` or `packed_or_encrypted_dex` and copy `OBFUSCATION_VENDOR_UNATTRIBUTED`. Native encryption fields are `execEntropy`, `maxLoadSegmentEntropy`, `hasRwxLoadSegment`, `suspectedEncryptedOrPacked`, and `packerMarkers[]`. Entropy alone is not proof of a named packer.

## Interpretation constraints

- Root `classes*.dex` files and asset DEX files are distinct. Do not add asset DEX counts into the application multidex budget unless the question asks for every DEX header.
- `method_ids_size` counts method references, not unique defined methods. Summing across multidex overcounts unique methods.
- Count only defined `Java_*` dynamic exports. Undefined `Java_*` symbols are imports or unresolved names.
- If `.text` is absent, JNI density is `unknown`. Never rewrite that value as `0`.
- `.symtab` hygiene is `stripped_clean`, `residual_stub` (16 or fewer entries), `retained_symtab`, or `unknown` when section headers are missing.
- DEX `method_ids`, `field_ids`, `type_ids`, and `proto_ids` may legally reach 65,536. `string_ids` is a uint32 count and may exceed 65,535.
- Partial DEX parse coverage cannot produce a `dex_budget_headroom` pass. Packed native containers such as `assets/lib/libs.spo` keep `release-16kb` from passing.
- Inspect every ABI directory. Do not treat the largest arm64 library as the whole native set.
- Container hits are inferred. If Superpack, Flutter, React Native/Hermes, Unity, or another catalog marker is present, do not claim full native coverage.
- 16 KB readiness combines manifest `extractNativeLibs`, stored ZIP data-offset alignment, and ELF64 `PT_LOAD` congruence. A single layer is not enough.
- `release-16kb` fails closed on `fail` or `unknown`. `atlas-publication` blocks invalid schema, hashes, or missing provenance and allows packaging warnings.
- Obfuscation classification is `none_or_d8`, `r8_proguard_standard`, `hardened_or_commercial_obfuscator`, `packed_or_encrypted_dex`, or `unknown`. Header-only DEX files that cannot yield class tables produce `unknown` unless other measured signals decide the tier.

## Exit codes

- `0` success
- `1` invalid input or evidence
- `2` usage error
- `3` policy failure
- `4` unresolved required check

If a required gate returns `unknown`, report the unresolved check and the related limitations. Do not treat `unknown` as `pass`.

## Safety

Stay on static structure. Do not extract APK entries to paths taken from archive names. Do not execute APK contents. Do not upload private applications or credentials. Use public or synthetic fixtures for examples.

## Out of scope for this version

S/A/B/C/D tier scoring and `reapk advise` are deferred. Do not invent a score from Evidence v2 fields.
