window.REAPK_TEARDOWN_CATALOG = {
  "schema": "reapk.teardown-catalog/1.0",
  "notes": "Curated clean-room architecture dossiers derived from public APK structure. Tiers are editorial labels from the teardown notes, not an automated reapk score.",
  "tier_scale": {
    "S": "Exceptional size and packaging discipline across DEX, native, and 16 KB readiness.",
    "A": "Strong packaging with only minor remaining costs.",
    "B": "Solid native hygiene with notable DEX, size, or runtime costs.",
    "C": "Significant packaging or coverage gaps.",
    "D": "Fails basic 16 KB or structural readiness."
  },
  "apps": [
    {
      "id": "chatgpt-1.2026.356",
      "name": "ChatGPT",
      "package": "com.openai.chatgpt",
      "version": "1.2026.356",
      "version_code": 2635606,
      "form_factor": "mobile",
      "release_date": "2026-12-25",
      "tier": "B+",
      "min_sdk": 29,
      "target_sdk": 37,
      "typical_install_bytes": 137026740,
      "abi": [
        "arm64-v8a"
      ],
      "extract_native_libs": false,
      "ready_16kb": true,
      "dex_files": 11,
      "dex_storage": "stored",
      "dex_bytes": 95272252,
      "method_ids_total": 596078,
      "dex_at_ceiling": 2,
      "baseline_prof_bytes": 80450,
      "native_bytes_arm64": 22198360,
      "largest_so": {
        "name": "libopenai_xplat_export.so",
        "bytes": 9472680
      },
      "architecture": "Valdi Rust + QuickJS + Skia runtime with 124 Zstandard .valdimodule files, WebRTC, and Kotlin Multiplatform.",
      "lessons": [
        "Valdi UI ships as 124 assets/*.valdimodule Zstandard archives: 8.86 MB stored, 50.17 MB decoded, about 5.7:1.",
        "libopenai_xplat_export.so is the cross-platform Valdi runtime. Strings identify Rust, QuickJS, and Skia.",
        "Stored DEX is 95.27 MB, 84.6 percent of base.apk. classes4.dex and classes5.dex sit at 65,536 method ids.",
        "Native libraries are stored, 16 KB ZIP aligned, and PT_LOAD 16 KB ready. Typical install is 137.03 MB."
      ],
      "teardown": "docs/teardowns/chatgpt-1.2026.356.md",
      "base_apk_sha256": "599b814b40577c40c9a8369ef3827584cec839dbbd16d98b43befe4adfab0f00"
    },
    {
      "id": "spotify-mobile-9.2.14.22",
      "name": "Spotify Mobile",
      "package": "com.spotify.music",
      "version": "9.2.14.22",
      "version_code": 150208666,
      "form_factor": "mobile",
      "release_date": "2026-12-18",
      "tier": "B+",
      "min_sdk": 24,
      "target_sdk": 37,
      "typical_install_bytes": 135294771,
      "abi": [
        "arm64-v8a"
      ],
      "extract_native_libs": false,
      "ready_16kb": true,
      "dex_files": 14,
      "dex_storage": "stored",
      "dex_bytes": 92943400,
      "method_ids_total": 705140,
      "dex_at_ceiling": 4,
      "baseline_prof_bytes": 94691,
      "native_bytes_arm64": 32591776,
      "largest_so": {
        "name": "liborbit-jni-spotify.so",
        "bytes": 24304664
      },
      "architecture": "Native C++ orbit core plus Rive, with a large stored multidex payload.",
      "lessons": [
        "Stored DEX is 92.94 MB, 92.1 percent of base.apk, so install size tracks unpacked DEX.",
        "liborbit-jni-spotify.so is 24.30 MB and 74.6 percent of the arm64 native payload.",
        "Four DEX files sit at 65,535 or 65,536 method ids. Native libraries are otherwise 16 KB ready.",
        "baseline.prof is 94,691 bytes. Typical install is 135.29 MB."
      ],
      "teardown": "docs/teardowns/spotify-mobile-9.2.14.22.md",
      "base_apk_sha256": "6e6ec0c7f861ba4c9ffeb8e45f9d5f557067a32f07a54a480e478868d011dd62"
    },
    {
      "id": "spotify-android-tv-9.2.8.2972",
      "name": "Spotify Android TV",
      "package": "com.spotify.tv.android",
      "version": "9.2.8.2972",
      "version_code": 149442892,
      "form_factor": "tv",
      "release_date": "2026-12-11",
      "tier": "A-",
      "min_sdk": 27,
      "target_sdk": 35,
      "typical_install_bytes": 48455492,
      "abi": [
        "arm64-v8a",
        "armeabi-v7a"
      ],
      "extract_native_libs": false,
      "ready_16kb": true,
      "dex_files": 4,
      "dex_storage": "stored",
      "dex_bytes": 16688320,
      "method_ids_total": 129380,
      "dex_at_ceiling": 1,
      "baseline_prof_bytes": 47230,
      "native_bytes_arm64": 27920560,
      "largest_so": {
        "name": "libfull-jni-spotify.so",
        "bytes": 26763632
      },
      "architecture": "Lean TV client sharing the Spotify native core as libfull-jni-spotify.so, with arm64 and armeabi-v7a splits.",
      "lessons": [
        "Typical arm64 install is 48.46 MB, about one third of Spotify Mobile.",
        "arm64 native payload is 27.92 MB and 16 KB ready. The 32-bit libraries also use 16 KB PT_LOAD alignment.",
        "baseline.prof is 47,230 bytes, a real profile for a compact DEX set.",
        "classes2.dex sits exactly at 65,536 method ids. That ceiling hit is the main remaining DEX risk."
      ],
      "teardown": "docs/teardowns/spotify-android-tv-9.2.8.2972.md",
      "base_apk_sha256": "809c30bfc9b40639702f265b2abec8f82f7b748a04b84c41816a357552d13a79"
    },
    {
      "id": "youtube-android-tv-8.08.300",
      "name": "YouTube for Android TV",
      "package": "com.google.android.youtube.tv",
      "version": "8.08.300",
      "version_code": 808300330,
      "form_factor": "tv",
      "release_date": "2026-12-13",
      "tier": "B+",
      "min_sdk": 24,
      "target_sdk": 36,
      "typical_install_bytes": 148187178,
      "abi": [
        "arm64-v8a"
      ],
      "extract_native_libs": false,
      "ready_16kb": true,
      "dex_files": 3,
      "dex_storage": "deflated",
      "dex_bytes": 8010748,
      "method_ids_total": 63987,
      "dex_at_ceiling": 0,
      "baseline_prof_bytes": 535,
      "native_bytes_arm64": 135603144,
      "largest_so": {
        "name": "libchrobalt.so",
        "bytes": 132778352
      },
      "architecture": "Thin Java shell over a Cobalt plus Chromium 138 native engine shipped as libchrobalt.so.",
      "lessons": [
        "libchrobalt.so is 132.78 MB, 97.9 percent of native bytes and 89.6 percent of the 148.19 MB install.",
        "The managed shell is small: 3 DEX files, deflated, 8.01 MB unpacked, max method_ids 58,307.",
        "baseline.prof is 535 bytes because the UI runtime is native Cobalt, not a large Java surface.",
        "Native libraries are stored and 16 KB ready. icudtl.dat at 6.94 MB is the largest non-native item."
      ],
      "teardown": "docs/teardowns/youtube-android-tv-8.08.300.md",
      "base_apk_sha256": "07e23a1a7c276ba251e595c2272d40f79eb5b766b4b3e89199e60b1ec399983f"
    }
  ]
};
