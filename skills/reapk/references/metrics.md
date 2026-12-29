# Evidence v2 metrics

Stable metric ids emitted by `reapk inspect` `0.1.0`. Query with `--metric` when the question names one field.

## zip

| Metric | Subject | Unit | Basis |
| --- | --- | --- | --- |
| `apk.byte_length` | apk | bytes | measured |
| `apk.sha256` | apk | | measured |
| `zip.entry_count` | apk | entries | measured |
| `zip.zip64` | apk | | measured |
| `zip.duplicate_name_count` | apk | names | derived |
| `zip.entry.method` | zip_entry | | measured |
| `zip.entry.data_offset` | zip_entry | bytes | measured |
| `zip.entry.stored_aligned_16kb` | zip_entry | | derived |
| `zip.native.stored_count` | apk | entries | derived |
| `zip.native.deflated_count` | apk | entries | derived |
| `zip.native.stored_aligned_16kb_count` | apk | entries | derived |
| `zip.native.stored_misaligned_count` | apk | entries | derived |

## manifest

| Metric | Subject | Notes |
| --- | --- | --- |
| `manifest.package` | AndroidManifest.xml | package name |
| `manifest.version_name` | AndroidManifest.xml | versionName |
| `manifest.version_code` | AndroidManifest.xml | versionCode |
| `manifest.min_sdk` | AndroidManifest.xml | minSdkVersion |
| `manifest.target_sdk` | AndroidManifest.xml | targetSdkVersion |
| `manifest.extract_native_libs` | AndroidManifest.xml | true, false, or null if absent |
| `manifest.leanback` | AndroidManifest.xml | `android.software.leanback` |
| `manifest.live_tv` | AndroidManifest.xml | `android.software.live_tv` |
| `manifest.leanback_launcher` | AndroidManifest.xml | `LEANBACK_LAUNCHER` category |

## dex

Root files match `classes.dex` or `classesN.dex`. Other `.dex` entries are asset DEX files.

| Metric | Notes |
| --- | --- |
| `dex.root.count` | root multidex files |
| `dex.asset.count` | asset DEX files |
| `dex.file.role` | `root` or `asset` |
| `dex.file.string_ids` | 16-bit string ids |
| `dex.file.type_ids` | 16-bit type ids |
| `dex.file.proto_ids` | 16-bit proto ids |
| `dex.file.field_ids` | 16-bit field ids |
| `dex.file.method_ids` | 16-bit method ids |
| `dex.file.class_defs` | class defs |
| `dex.file.*_headroom` | `65535 - count` |

## elf

| Metric | Notes |
| --- | --- |
| `elf.library.count` | libraries under `lib/<abi>/` |
| `elf.library.sha256` | uncompressed library hash |
| `elf.library.class` | 32 or 64 |
| `elf.library.machine` | ELF e_machine |
| `elf.library.abi_match` | ABI directory versus class and machine |
| `elf.library.pt_load_16kb` | every `PT_LOAD` has `p_align >= 16384` and `(p_vaddr - p_offset) % 16384 == 0` |
| `elf.library.symtab_hygiene` | `stripped_clean`, `residual_stub`, `retained_symtab` |
| `elf.library.dt_needed` | `DT_NEEDED` names |
| `elf.library.jni_onload` | defined `JNI_OnLoad` export |
| `elf.library.java_exports_defined_count` | defined `Java_*` exports only |
| `elf.library.java_exports_undefined_count` | undefined `Java_*` symbols |
| `elf.library.jni_density_per_mib_text` | defined Java exports per MiB of `.text`, or `unknown` |

## containers

| Metric | Notes |
| --- | --- |
| `container.detected_count` | inferred catalog hits |
| `container.detected_ids` | detector ids |
| `container.native_coverage_complete` | false when a container is inferred or ELF inspection failed |
| `container.hit.label` | always `inferred` |
| `container.hit.markers` | matched catalog markers |
