# Spotify Mobile 9.2.14.22

Package `com.spotify.music`, versionCode 150208666, minSdk 24, targetSdk 37. Public bundle date 2026-12-18. Base APK SHA-256 `6e6ec0c7f861ba4c9ffeb8e45f9d5f557067a32f07a54a480e478868d011dd62`.

Editorial tier: **B+**. Native hygiene is strong. Managed code volume and DEX ceiling pressure dominate.

## Architecture

Spotify Mobile keeps a large native C++ core in `liborbit-jni-spotify.so` (24,304,664 bytes, 74.6 percent of arm64 native). `librive-android.so` (3.96 MB) supplies the Rive runtime. The rest of the native set is smaller support libraries.

The orbit library contains a small embedded ZIP resource bundle. That payload is not a Superpack or other native-library container.

## Packaging facts

- Typical install (base + arm64 + xxhdpi + en): 135,294,771 bytes
- `extractNativeLibs=false`. 12 arm64 libraries, 32,591,776 bytes, stored, ZIP 16 KB aligned, PT_LOAD 16 KB
- 14 root DEX files, stored, 92,943,400 bytes, 92.1 percent of base.apk
- method_ids total 705,140. `classes4.dex` and `classes9.dex` are at 65,536. `classes.dex` and `classes2.dex` are at 65,535
- `assets/dexopt/baseline.prof` is 94,691 bytes

## Lessons

1. When DEX is stored, install footprint equals unpacked DEX. Compression in transit does not shrink the installed base APK.
2. A single native core can still leave the APK managed-code heavy. Here DEX is the size lever, not `.so` files.
3. Four DEX files at or one below 65,536 means the multidex layout is packed to the 16-bit ceiling.
4. Config splits that omit `extractNativeLibs` need `--base` before `release-16kb` can decide 16 KB ZIP policy.

Inspect with `reapk inspect base.apk`. Query native size with `reapk query split_config.arm64_v8a.apk --layer elf`.
