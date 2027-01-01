# Dexscope

Dexscope is a path-first Android APK and Dalvik bytecode analysis CLI. It is one
binary, written in [Blood](https://github.com/anomalyco/blood), that is both the
client and the local daemon. The daemon keeps opened APKs in memory between
commands. It starts with the first command that needs it and stops after 30 idle
minutes.

```bash
dexscope inspect-class ./app.apk 'Lcom/example/Main;'
dexscope server
```

## Install

Dexscope needs an Apple Silicon Mac with macOS 15 or newer. Download the
[latest release](https://github.com/crimera/dexscope/releases/latest), or:

```bash
mkdir -p ~/.local/bin
curl -fsSL https://github.com/crimera/dexscope/releases/latest/download/dexscope-macos-arm64.tar.gz |
  tar -xz -C ~/.local/bin --strip-components 1 dexscope-macos-arm64/dexscope
```

The binary is not notarized: if you download the archive with a browser, clear
the quarantine flag with `xattr -d com.apple.quarantine <archive>` before
extracting it. Version 0.0.1 also installed `dexscope-server`, which is no longer
used and can be deleted.

### From source

Install [Blood](https://github.com/anomalyco/blood) 0.0.28. `blood/workspace.blood`
pins that version, and a newer `blood` offers to download it.

```bash
git clone https://github.com/crimera/dexscope
cd dexscope/blood
blood build dexscope.main --release -o build/dexscope
mkdir -p ~/.local/bin
install -m 755 build/dexscope ~/.local/bin/dexscope
```

A build from source reports version `0.0.0-dev`.

### Verify

After an upgrade, `restart` replaces a daemon that still runs the old version:

```bash
dexscope --version
dexscope daemon restart
dexscope ping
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
dexscope map ./old.apk ./new.apk 'Lcom/example/a7;'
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

Run these in `blood/`:

```bash
blood check                                           # type-check
blood test                                            # all tests; name a package to run fewer, such as `server`
blood build dexscope.main --release -o build/dexscope
```

To try a build without touching the daemon you use, give it a socket of its own
with `DEXSCOPE_SOCKET=/tmp/dexscope-dev.sock`.

The scripts in `blood/tests` compare Dexscope with its earlier Rust and Kotlin
versions. They need builds of those in `blood/build`, which are not in git.

## Releases

Every push to `main` runs the tests and then
[semantic-release](https://semantic-release.gitbook.io), which picks the next
version from the commit subjects since the last tag and publishes the macOS
archive. Pull requests run the same tests and build the archive without
publishing it.


- `fix:` and `perf:` release a patch version.
- `feat:` and breaking changes (`feat!:`) release a minor version while
  Dexscope is below 1.0. To release 1.0, remove the `breaking` rule from
  `.releaserc.json` and push a breaking change.
- Other types (`docs:`, `test:`, `ci:`, `chore:`) release nothing.

To rebuild the archive of an existing tag from v0.1.0 on, run the Release
workflow manually with that tag.

To move to another Blood version, run `blood toolchain use X.Y.Z` in `blood/` and
update the commit of `setup-blood` in `.github/workflows/release.yml`.

## License

Dexscope is licensed under the [GNU Affero General Public License v3.0 or
later](LICENSE). See [NOTICE](NOTICE) for third-party attributions.

### Credits

Dexscope's DEX and APK handling uses code from
[Reseam](https://github.com/Reseam/reseam), Copyright (C) 2026 Reseam contributors,
licensed under AGPL-3.0-or-later with additional terms under section 7.
Dexscope is a separate project and is not affiliated with or endorsed by
Reseam.
