# reapk

`reapk` is an MIT-licensed, clean-room toolkit for defensive static structural inspection of Android APKs. It records formal Evidence v2 provenance and evaluates cross-layer release gates. It does not decompile applications, recover source, or search for vulnerabilities.

The repository also keeps shared architecture learnings. Curated teardown notes live in `docs/teardowns/`. The static Architecture Explorer at `docs/explorer/index.html` lets engineers search those dossiers by app, form factor, tier, and release date.

Phase 1 covers the contract, a streaming CLI, policies, an agent skill, and tests. Automated tier scoring and `reapk advise` are out of scope for this release.

## What it inspects

The analyzer reads an APK as a ZIP archive and reports:

- ZIP layout, including ZIP32 and ZIP64 central directories, stored versus deflated entries, and 16 KB data-offset alignment for stored native libraries
- Binary `AndroidManifest.xml` fields: package, versionCode, versionName, minSdkVersion, targetSdkVersion, `extractNativeLibs`, and Android TV markers
- DEX headers for root `classes*.dex` files and asset DEX files, kept distinct, including 16-bit symbol counts and remaining headroom to 65,536
- ELF32 and ELF64 libraries for every ABI, including `PT_LOAD` 16 KB checks, `.symtab` hygiene, `DT_NEEDED`, `JNI_OnLoad`, and defined `Java_*` exports
- Inferred container and framework markers such as Superpack, Flutter, React Native/Hermes, and Unity
- Obfuscation and hardening signals: DEX compiler markers, class-name ratios, resource path shortening, packer Application stubs, native ELF entropy and RWX segments, RASP library names, and high-entropy opaque assets

Inspection is streaming. The CLI hashes the APK with positional reads, locates the ZIP End of Central Directory, and reads the central directory without loading a 350 MB archive into memory as one buffer. Entries are never extracted to disk paths derived from archive names.

## Requirements

- Node.js 20 or newer
- npm workspaces

Runtime CLI code uses Node.js built-ins only (`fs`, `crypto`, `zlib`, `path`). TypeScript is a development dependency used to compile `dist/`.

## Build and test

```bash
npm install
npm run build
npm test
npm run typecheck
```

Run the compiled CLI directly:

```bash
node packages/cli/dist/cli/src/main.js inspect path/to/app.apk
```

## CLI

```text
reapk inspect <apk> [--base <base.apk>] [--summary]
reapk query <apk|evidence.json> --layer <layer> [--metric <metric>] [--base <base.apk>]
reapk query <apk|evidence.json> --view obfuscation [--base <base.apk>]
reapk validate <evidence.json>
reapk gate <evidence.json|apk> --policy <policy.json> [--base <base.apk>]
reapk diff <a.json> <b.json>
reapk atlas build --output <snapshot.json> <evidence.json...>
reapk atlas verify <snapshot.json>
```

`--base` supplies the base APK when inspecting a config split that omits `extractNativeLibs`. The split then inherits that value from the base manifest.

Exit codes:

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Invalid input or evidence |
| 2 | Usage error |
| 3 | Policy failure |
| 4 | Unresolved required check |

Structured data goes to stdout. Diagnostics go to stderr.

`query --layer` accepts `zip`, `manifest`, `dex`, `elf`, `containers`, or `obfuscation`. `query --view obfuscation` prints the classification, detected tools with evidence and confidence, numeric metrics, and per-library native encryption fields.

## Evidence v2

Evidence records use schema id `reapk.evidence/2.0`. Each record contains:

- `target`: APK SHA-256 and byte length
- `provenance`: root APK hash, analyzer version, analyzer config hash, and per-entry hashes
- `coverage`: per-layer inspection status
- `observations[]`: typed metrics with stable `metric` ids, `subject`, `value`, `unit`, and `basis` (`measured` or `derived`)
- `limitations[]`: machine-readable `code` values plus affected layers and observation ids

JSON Schema draft 2020-12 files live under `schemas/`. Canonical hashing uses RFC 8785 JSON serialization.

Gate reports are separate documents. They reference the evidence hash and policy hash. They are never written back into the evidence record. Gate statuses are `pass`, `warn`, `fail`, `unknown`, and `not_applicable`.

Atlas snapshots are immutable indexes. Evidence record SHA-256 values are stored in the snapshot, outside the records themselves.

## Policies

- `policies/release-16kb.json` fails closed on failures or unknowns for the five cross-layer gates
- `policies/atlas-publication.json` blocks invalid schema, hashes, or missing provenance, and allows real app packaging warnings
- `policies/detectors/obfuscation-hardening.json` holds compiler, packer, RASP, and entropy thresholds used by `reapk inspect`

The five cross-layer gates are:

1. 16 KB readiness (`extractNativeLibs`, stored ZIP alignment, ELF64 `PT_LOAD`)
2. DEX budget headroom (warn at 60,000, legal ceiling 65,536; partial DEX parse coverage fails closed)
3. JNI consistency
4. Native hygiene
5. Container coverage

## Historical baselines

`fixtures/baselines/rea_apk_benchmarks.json` is a read-only historical dataset. Its legacy Python `evidence_v2` records store free-text observations. `packages/contract` can inspect that format, and it does not rewrite those records into Evidence v2.

`fixtures/baselines/rea_ab_ablation.json` records a byte-volume ablation in which filtered evidence was about 865 times smaller than unfiltered CLI dumps. That measurement is historical context for why Evidence v2 exists. It is not a runtime dependency.

## Architecture Explorer and teardowns

Open `docs/explorer/index.html` in a browser. The page is a zero-build static explorer powered by `docs/teardowns/catalog.json`. It includes search, a Mobile versus TV filter, editorial S/A/B/C/D tier badges, release dates, and click-to-inspect dossiers.

Current dossiers:

- ChatGPT `1.2026.356`: Valdi Rust + QuickJS + Skia runtime, 124 Zstandard `.valdimodule` files at about 5.7:1, and 95.27 MB stored DEX
- Spotify Mobile `9.2.14.22`: 92.94 MB stored DEX and `liborbit-jni-spotify.so`
- Spotify Android TV `9.2.8.2972`: 48.46 MB arm64 install, 16 KB ready, 47.2 KB Baseline Profile, editorial tier A-
- YouTube for Android TV `8.08.300`: 132.78 MB `libchrobalt.so` Cobalt + Chromium 138 engine

To add another APK, run `reapk inspect`, write a note under `docs/teardowns/`, and append an entry to the catalog. See `docs/teardowns/README.md`.

## Agent skill

See `skills/reapk/SKILL.md`. Agents should prefer Evidence v2 and `reapk query`, and they should always propagate `limitations[]`.

## License

MIT. See `LICENSE`.
