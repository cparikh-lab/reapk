# YouTube for Android TV 8.08.300

Package `com.google.android.youtube.tv`, versionCode 808300330, minSdk 24, targetSdk 36. Public bundle date 2026-12-13. Base APK SHA-256 `07e23a1a7c276ba251e595c2272d40f79eb5b766b4b3e89199e60b1ec399983f`.

Editorial tier: **B+**. Packaging is clean. One native runtime library dominates install size.

## Architecture

YouTube TV is a thin Java shell over a native Cobalt and Chromium engine. `libchrobalt.so` is 132,778,352 bytes, 97.9 percent of native bytes and 89.6 percent of the install. Native strings identify Cobalt, Starboard, and Chromium 138 (`Chrome/138.0.7204.311`). The library has `JNI_OnLoad` and 175 defined `Java_*` exports.

`icudtl.dat` (6.94 MB stored) is the largest non-native item and belongs to the Cobalt/Chromium runtime.

## Packaging facts

- Install (base + arm64): 148,187,178 bytes
- `extractNativeLibs=false`. 6 arm64 libraries, 135,603,144 bytes, stored, ZIP 16 KB aligned, PT_LOAD at least 16 KB
- `libchrobalt.so` uses 16 KB and 64 KB `PT_LOAD` alignments
- 3 root DEX files, deflated, 3,553,084 compressed / 8,010,748 unpacked. method_ids total 63,987. Max is 58,307 on `classes2.dex`
- `assets/dexopt/baseline.prof` is 535 bytes

## Lessons

1. A TV app can keep Java small and deflated when the UI runtime is a native browser engine.
2. One 132.78 MB `.so` sets the install size. Native mapping and 16 KB alignment matter more here than multidex packing.
3. A tiny Baseline Profile is expected when the managed shell is only 8 MB unpacked. Do not score profile bytes without that context.
4. DEX headroom is comfortable: 7,229 method ids remain on the largest file. That is the opposite of the stored-DEX mobile apps in this set.

Inspect with `reapk inspect base.apk` and `reapk inspect split_config.arm64_v8a.apk --base base.apk`.
