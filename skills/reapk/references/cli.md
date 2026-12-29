# reapk CLI 0.1.0

Run the compiled binary with Node.js 20 or newer:

```bash
node packages/cli/dist/cli/src/main.js <command>
```

## Commands

### inspect

```bash
reapk inspect app.apk
reapk inspect app.apk --summary
reapk inspect split_config.arm64_v8a.apk --base base.apk
```

Writes one Evidence v2 record to stdout. `--base` inherits `extractNativeLibs` from the base APK when the target split does not declare it.

### query

```bash
reapk query app.apk --layer elf --metric elf.library.pt_load_16kb
reapk query split.apk --layer manifest --base base.apk
reapk query evidence.json --view obfuscation
reapk query app.apk --layer obfuscation
```

Writes matching observations and related limitations. Always keep the limitations.

### validate

```bash
reapk validate evidence.json
```

Accepts Evidence v2, policy, gate report, or atlas snapshot documents. Legacy Python baselines fail validation.

### gate

```bash
reapk gate evidence.json --policy policies/release-16kb.json
reapk gate split.apk --policy policies/release-16kb.json --base base.apk
```

Writes a gate report. The target may be Evidence v2 JSON or an APK. `--base` is valid only with an APK target. Exit `3` on policy failure. Exit `4` on an unresolved required check.

### diff

```bash
reapk diff old.json new.json
```

Compares observations by metric and subject.

### atlas

```bash
reapk atlas build --output snapshot.json evidence-a.json evidence-b.json
reapk atlas verify snapshot.json
```

The snapshot stores evidence record SHA-256 values. Verify recomputes those hashes from the referenced files.

## Streams and exit codes

Stdout is JSON data. Stderr is diagnostics and usage text.

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Invalid input or evidence |
| 2 | Usage error |
| 3 | Policy failure |
| 4 | Unresolved required check |
