# Cross-layer gates

Gate reports use schema `reapk.gate-report/1.0`. Status values are `pass`, `warn`, `fail`, `unknown`, and `not_applicable`.

## sixteen_kb_readiness

Inputs:

- `manifest.extract_native_libs`
- stored native ZIP alignment when `extractNativeLibs` is false
- ELF64 `PT_LOAD` 16 KB checks for every 64-bit library

Results:

- `unknown` if `extractNativeLibs` is missing or any ELF64 `PT_LOAD` status is unknown
- `unknown` if a packed native container such as `libs.so`, `libs.spo`, or `*.spk.*` is present and inner ELF libraries were not inspected
- `unknown` if a split APK omits `extractNativeLibs` and `--base` was not used to inherit it
- `fail` if any ELF64 library fails 16 KB `PT_LOAD` checks
- `fail` if `extractNativeLibs` is false and a native library is deflated or stored without 16 KB data-offset alignment
- `pass` otherwise

32-bit ABI alignment is reported in evidence and is not the ELF64 gate input.

## dex_budget_headroom

Applies to root `classes*.dex` files.

- `unknown` if DEX coverage is partial, failed, or unknown
- `fail` if any 16-bit count exceeds 65,536
- `warn` if any 16-bit count is at or above the policy warning threshold (default 60,000)
- `pass` if every 16-bit count is below the warning threshold
- `not_applicable` if no root DEX files exist
- Legal counts of 65,535 and 65,536 warn under the default threshold and do not fail

Asset DEX files are reported separately.

## jni_consistency

- Compares defined `Java_*` export counts for the same library name across ABIs
- Warns when undefined `Java_*` symbols are present
- `not_applicable` when no native libraries exist

## native_hygiene

- `fail` on ABI class or machine mismatch
- `warn` on `retained_symtab`
- `pass` for `stripped_clean` or `residual_stub` with matching ABI
- `unknown` when ABI match cannot be determined
- `unknown` when `.symtab` hygiene is `unknown` because section headers are missing

## container_coverage

- `pass` only when `container.native_coverage_complete` is true
- `warn` when a catalog detector fires or native inspection is incomplete
- Never treat an inferred container as fully unpacked

## Policies

`policies/release-16kb.json` marks all five gates required and fails closed on `fail` or `unknown`.

`policies/atlas-publication.json` requires `schema_valid`, `provenance_complete`, and `hashes_match`. Packaging gates are optional and may warn.
