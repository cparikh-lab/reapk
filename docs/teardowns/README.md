# Teardown learnings

These notes record clean-room static architecture lessons from public APK structure. They do not include decompiled source, recovered secrets, or private application data.

The structured catalog is `docs/teardowns/catalog.json`. The Architecture Explorer at `docs/explorer/index.html` reads that catalog.

## Apps in this set

| App | Version | Form | Release | Tier |
| --- | --- | --- | --- | --- |
| [ChatGPT](chatgpt-1.2026.356.md) | 1.2026.356 | Mobile | 2026-12-25 | B+ |
| [Spotify Mobile](spotify-mobile-9.2.14.22.md) | 9.2.14.22 | Mobile | 2026-12-18 | B+ |
| [Spotify Android TV](spotify-android-tv-9.2.8.2972.md) | 9.2.8.2972 | TV | 2026-12-11 | A- |
| [YouTube for Android TV](youtube-android-tv-8.08.300.md) | 8.08.300 | TV | 2026-12-13 | B+ |

Tiers are editorial labels from these notes. `reapk` 0.1.0 does not emit an automated S/A/B/C/D score.

## Add another APK

1. Inspect the APK with `reapk inspect app.apk` and keep the Evidence v2 record.
2. For a config split, pass `--base base.apk` so `extractNativeLibs` can be inherited.
3. Gate the record with `policies/release-16kb.json` if you want the release checks.
4. Add a Markdown note under `docs/teardowns/` with the architectural lesson, not a raw dump.
5. Append one object to `apps[]` in `catalog.json` using the same fields as the existing entries.
6. Reload `docs/explorer/index.html`.

Required catalog fields: `id`, `name`, `package`, `version`, `form_factor` (`mobile` or `tv`), `release_date`, `tier`, `architecture`, `lessons`, and `teardown`.
