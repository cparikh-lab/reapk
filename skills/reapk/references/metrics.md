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
| `manifest.extract_native_libs_origin` | AndroidManifest.xml | `declared`, `inherited_from_base`, `not_declared_in_split`, or `absent` |
| `manifest.split_name` | AndroidManifest.xml | split id, or null |
| `manifest.is_split_apk` | AndroidManifest.xml | true when the manifest `split` attribute is present |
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
| `dex.file.string_ids` | uint32 string ids, may exceed 65,535 |
| `dex.file.type_ids` | 16-bit type ids, legal count 0..65536 |
| `dex.file.proto_ids` | 16-bit proto ids, legal count 0..65536 |
| `dex.file.field_ids` | 16-bit field ids, legal count 0..65536 |
| `dex.file.method_ids` | 16-bit method ids, legal count 0..65536 |
| `dex.file.class_defs` | class defs |
| `dex.file.string_ids_headroom` | `65536 - count` when count is at most 65,536, otherwise null |
| `dex.file.type_ids_headroom` | `65536 - count` |
| `dex.file.proto_ids_headroom` | `65536 - count` |
| `dex.file.field_ids_headroom` | `65536 - count` |
| `dex.file.method_ids_headroom` | `65536 - count` |

## elf

| Metric | Notes |
| --- | --- |
| `elf.library.count` | libraries under `lib/<abi>/` |
| `elf.library.sha256` | uncompressed library hash |
| `elf.library.class` | 32 or 64 |
| `elf.library.machine` | ELF e_machine |
| `elf.library.abi_match` | ABI directory versus class and machine |
| `elf.library.pt_load_16kb` | every `PT_LOAD` has `p_align >= 16384` and `(p_vaddr - p_offset) % 16384 == 0` |
| `elf.library.section_headers_present` | true when named section headers are usable |
| `elf.library.symtab_hygiene` | `stripped_clean`, `residual_stub`, `retained_symtab`, or `unknown` |
| `elf.library.dynsym_count` | dynamic symbol count, or null when unknown |
| `elf.library.dynsym_count_known` | true when the count came from a section or hash table |
| `elf.library.dt_needed` | `DT_NEEDED` names |
| `elf.library.jni_onload` | defined `JNI_OnLoad` export |
| `elf.library.java_exports_defined_count` | defined `Java_*` exports only |
| `elf.library.java_exports_undefined_count` | undefined `Java_*` symbols |
| `elf.library.jni_density_per_mib_text` | defined Java exports per MiB of `.text`, or `unknown` |
| `elf.library.exec_entropy` | Shannon entropy of executable `PT_LOAD` segments, bits/byte |
| `elf.library.text_entropy` | Shannon entropy of `.text` when present |
| `elf.library.max_load_segment_entropy` | max `PT_LOAD` entropy excluding `.gnu_debugdata` overlap |
| `elf.library.max_note_or_non_load_entropy` | max entropy of `PT_NOTE` or other non-`PT_LOAD` segments with `p_filesz >= 4096` |
| `elf.library.has_rwx_load_segment` | true when any `PT_LOAD` has `PF_R|PF_W|PF_X` |
| `elf.library.suspected_encrypted_or_packed` | true on high executable entropy, high-entropy `PT_NOTE` payload, UPX markers, or high-entropy non-standard sections |
| `elf.library.encryption_evidence` | exact native encryption evidence strings such as `high_entropy_pt_note_payload` |
| `elf.library.packer_markers` | observed `UPX0`, `UPX1`, or `UPX!` strings |

## obfuscation

| Metric | Notes |
| --- | --- |
| `obfuscation.classification` | `none_or_d8`, `r8_proguard_standard`, `hardened_or_commercial_obfuscator`, `packed_or_encrypted_dex`, or `unknown` |
| `obfuscation.classification_confidence` | `high`, `medium`, or `low` |
| `obfuscation.detected_tools` | `{ id, name, category, confidence, evidence[] }` |
| `obfuscation.compiler_markers` | exact `~~R8`, `~~D8`, ProGuard, Redex, or commercial strings |
| `obfuscation.class.ratio` | short obfuscated app classes divided by app classes |
| `obfuscation.res.shortened_ratio` | shortened `res/` or flattened `r/` entries |
| `obfuscation.native.sectionless_elf_count` | ELFs with `e_shnum === 0` or missing named sections |
| `obfuscation.assets.high_entropy` | opaque `assets/` paths with entropy >= 7.5 and size >= 1024 |
| `obfuscation.elf.exec_entropy` | per-library executable entropy |

## containers

| Metric | Notes |
| --- | --- |
| `container.detected_count` | inferred catalog hits |
| `container.detected_ids` | detector ids |
| `container.native_coverage_complete` | false when a container is inferred or ELF inspection failed |
| `container.packed_native_uninspected` | true when a packed native container is present |
| `container.packed_native_names` | ZIP names of packed native containers |
| `container.hit.label` | always `inferred` |
| `container.hit.markers` | matched catalog markers |
