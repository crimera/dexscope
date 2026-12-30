# Dexscope

Dexscope is a path-first Android APK and Dalvik bytecode analysis CLI. It
provides one command-line entry point backed by a persistent local daemon.

```bash
dexscope inspect-class ./app.apk 'Lcom/example/Main;'
dexscope server
```

## Install

Build and install the native client and JVM daemon launcher:

```bash
./gradlew install
```

Verify the installation:

```bash
dexscope --version
dexscope ping
dexscope daemon status
```

For machines without Java, build the optional platform-specific runtime
distribution:

```bash
./gradlew clean jlinkDist
```

## Common commands

```bash
dexscope search-classes ./app.apk --query Main
dexscope inspect-method ./app.apk 'Lcom/example/Main;->render()V'
dexscope enum ./app.apk 'Lcom/example/Mode;'
dexscope trace-arg ./app.apk 'Lcom/example/Main;->render()V' --at-index 12 --reg v3
dexscope grep-insns ./app.apk --package Lcom/example/ --pattern 'needle'
dexscope manifest ./app.apk --package
dexscope anchors ./app.apk --string 'anchor'
dexscope color ./app.apk '#0C1014'
dexscope xref ./app.apk 'Lcom/example/Main;->render()V'
dexscope jadx ./app.apk 'Lcom/example/Main;' --limit 40
dexscope churn ./app.apk -o churned.apk --mode names --map map.json
dexscope churn ./app.apk -o churned.apk --mode strict --touched-from patched.apk --map map.json
dexscope churn ./app.apk -o churned.apk --mode prepend-param --scope Lcom/example/ --map map.json
dexscope hook-diff patched.apk churned-patched.apk --map map.json
dexscope smali ./app.apk 'Lcom/example/Main;' > Main.smali
dexscope dump-class ./app.apk 'Lcom/example/Main;' --color always
```

`smali` is also available as `dump-class`. `--color auto|always|never` defaults
to terminal-only highlighting; redirected output stays clean smali. JSON output
is uncolored, and `--color always` cannot be combined with `--json`.

All analysis commands accept an explicit APK or container path. Multiple
artifacts can be supplied with repeated `--apk` options for comparisons.

## Documentation

- [Documentation index](docs/README.md)
- [Architecture](docs/architecture/)
- [Analysis](docs/analysis/)
- [CLI](docs/cli/)
- [Storage](docs/storage/)
- [Performance](docs/performance/)
- [Validation](docs/audits/)
- [Roadmap](docs/planning/ROADMAP.md)

## Development

```bash
./gradlew clean test --no-daemon
cargo test --manifest-path client-native/Cargo.toml
```

`bin/dexscope` is a source-tree development wrapper. It uses the native client
when available and otherwise falls back to the JVM launcher.

## License

Dexscope is licensed under the [GNU Affero General Public License v3.0 or
later](LICENSE). See [NOTICE](NOTICE) for third-party attributions.

### Credits

Dexscope's native DEX and APK handling uses code from
[Reseam](https://github.com/Reseam/reseam), Copyright (C) 2026 Cossale and
Reseam contributors, licensed under AGPL-3.0-or-later with additional terms
under section 7. Dexscope is a separate project and is not affiliated with
or endorsed by Reseam.
