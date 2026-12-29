# ChatGPT 1.2026.356

Package `com.openai.chatgpt`, versionCode 2635606, minSdk 29, targetSdk 37. Public bundle date 2026-12-25. Base APK SHA-256 `599b814b40577c40c9a8369ef3827584cec839dbbd16d98b43befe4adfab0f00`.

Editorial tier: **B+**. Native packaging is clean. Stored DEX and DEX ceiling pressure hold the score back.

## Architecture

ChatGPT is a hybrid client:

- Kotlin and Compose on the Android side, plus Compose Multiplatform resources
- A Valdi runtime in `libopenai_xplat_export.so` (9.47 MB). Native strings identify Rust, QuickJS, and Skia
- WebRTC in `liblkjingle_peerconnection_so.so` (6.01 MB)
- UI modules shipped as 124 `assets/*.valdimodule` files

Each `.valdimodule` is a Zstandard frame. The 124 modules occupy 8.86 MB stored and 50.17 MB decoded, about 5.7:1. The largest is `visualization_renderer.valdimodule` at 1.44 MB stored and 6.21 MB decoded.

## Packaging facts

- Typical install (base + arm64 + xxhdpi + en): 137,026,740 bytes
- `extractNativeLibs=false`. 14 arm64 libraries, 22,198,360 bytes, stored, ZIP 16 KB aligned, PT_LOAD 16 KB
- 11 root DEX files, stored, 95,272,252 bytes, 84.6 percent of base.apk
- method_ids total 596,078. `classes4.dex` and `classes5.dex` are at 65,536. `classes2.dex` is at 65,535
- `assets/dexopt/baseline.prof` is 80,450 bytes

## Lessons

1. A cross-platform UI runtime can keep native size moderate while moving feature UI into compressed modules.
2. Zstandard module packs save download size. Decoded size still matters if the runtime unpacks modules to disk.
3. Stored DEX at 95.27 MB dominates the base APK. Multidex files packed to 65,536 leave no method-id headroom.
4. Repeating `extractNativeLibs=false` on config splits lets per-split 16 KB checks resolve without a base APK.

Inspect with `reapk inspect base.apk`. Detect Valdi modules by the `assets/*.valdimodule` marker.
