# Spotify Android TV 9.2.8.2972

Package `com.spotify.tv.android`, versionCode 149442892, minSdk 27, targetSdk 35. Public bundle date 2026-12-11. Base APK SHA-256 `809c30bfc9b40639702f265b2abec8f82f7b748a04b84c41816a357552d13a79`.

Editorial tier: **A-**. This is the size-discipline blueprint in the set.

## Architecture

Spotify TV ships the same native product core as mobile, named `libfull-jni-spotify.so` on TV. The arm64 copy is 26,763,632 bytes, 95.9 percent of the arm64 native payload. The library exports `JNI_OnLoad` and no `Java_*` names, which is consistent with a RegisterNatives style core.

The bundle includes both `arm64-v8a` and `armeabi-v7a`. Strings that mention Hermes refer to an internal connectivity type, not the Hermes JavaScript engine.

## Packaging facts

- Typical arm64 install (base + arm64 + xhdpi + en): 48,455,492 bytes
- Typical 32-bit install: 39,141,200 bytes
- `extractNativeLibs=false`. arm64: 6 libraries, 27,920,560 bytes. armeabi-v7a: 6 libraries, 18,604,372 bytes
- All inspected libraries are stored, ZIP 16 KB aligned, and PT_LOAD 16 KB, including the 32-bit set
- 4 root DEX files, stored, 16,688,320 bytes. method_ids total 129,380
- `classes2.dex` is exactly 65,536 method ids
- `assets/dexopt/baseline.prof` is 47,230 bytes

## Lessons

1. A TV client can keep the same native core and still land near 48 MB by shrinking DEX, resources, and ABI-specific splits.
2. 16 KB `PT_LOAD` alignment on armeabi-v7a is possible and worth checking separately from arm64.
3. A 47.2 KB Baseline Profile is meaningful on a 16.7 MB DEX set. Profile size should be read against managed-code size.
4. One DEX at 65,536 is still a ceiling hit. A legal count of 65,536 must be measured, not dropped as a parse failure.

Inspect the arm64 split with `reapk inspect split_config.arm64_v8a.apk --base base.apk`.
