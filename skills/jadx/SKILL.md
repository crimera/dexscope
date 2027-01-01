---
name: jadx
description: Decompile a few Android classes to Java with the jadx CLI without loading the machine. Use when smali from dexscope is not enough and Java source for specific classes in an APK is needed, or when a jadx run is slow, large, or fails on a method.
---

# jadx, a few classes at a time

1. **Start with dexscope.** Find the class with `search-classes`, `find`, or `anchors`, then read it with
   `inspect-class` and `inspect-method`. That is often enough, and smali is what patches match on.
   Use jadx when the control flow is too tangled to follow in smali.
2. **Decompile only the classes you need.** Never run jadx on a whole X- or Instagram-size APK by default:
   even with `--single-class` it loads every DEX file.

Measured with jadx 1.5.6 on a 16 GB, 10-core Mac, for a small class of X 12.54.3 and `InstagramMainActivity`
(8,000 lines of Java) of Instagram 448:

| Input | X | Instagram |
|---|---|---|
| Smali of the class, `-Xmx1g` | 0.8 s, 230 MB | 1.7 s, 340 MB |
| The one DEX file with the class, `-Xmx1g` | 2.4 s, 660 MB | 4.3 s, 930 MB |
| Whole APK, `-Xmx4g` (it used all of it) | 36 s, 4.1 GB | 81 s, 4.3 GB |

## Recipe: smali in, Java out

`dexscope smali` writes one class and jadx reads smali, so nothing else is loaded. Results are kept per APK.
Save this as a script and run `bash jadx-class.sh app.apk 'Lcom/example/Foo;'`:

```bash
APK=$1 CLASS=$2                       # single quotes around the class: names contain $
NAME=${CLASS#L}; NAME=${NAME%;}; NAME=$(printf %s "$NAME" | tr / .)
CACHE=$HOME/.cache/jadx-src; OUT=$CACHE/$(shasum -a 256 "$APK" | cut -c1-16); mkdir -p "$OUT"
# The checksum keeps X.0aB and X.0AB apart on a case-insensitive disk.
JAVA=$OUT/$NAME.$(printf %s "$NAME" | cksum | cut -d' ' -f1).java
if [ ! -s "$JAVA" ]; then
  TMP=$(mktemp -d) || exit 1
  trap 'rm -rf "$TMP"' EXIT           # only the directory made here
  dexscope --no-hints smali "$APK" "$CLASS" > "$TMP/c.smali" &&
  JADX_OPTS=-Xmx1g lockf -k -t 300 "$CACHE/lock" perl -e 'alarm shift; exec @ARGV or die' 60 \
    jadx --no-res -j 1 --log-level error --single-class "$NAME" --single-class-output "$JAVA" "$TMP/c.smali"
fi
[ -s "$JAVA" ] && wc -l "$JAVA"
```

- **Read the saved file** with `grep -n` and `sed -n '100,160p'`. Do not run jadx again for another slice.
- **One jadx at a time**: `lockf` waits for the previous one (on Linux: `flock -w 300 FILE`). `perl` is the time
  limit, since older macOS has no `timeout`; exit status 142 means it ran out.
- **Heap**: the launcher reads `JAVA_OPTS` and `JADX_OPTS`. Its own default allows 70% of RAM. It also asks for 256 MB
  at the start, so a cap below that fails. `-j` makes no difference with `--single-class`.
- **Exit status 3** means some method failed; the file is still written.

## Names and context

- `--single-class` takes `com.example.Foo` or `Lcom/example/Foo;`, not `com/example/Foo`. The name in the APK works
  even where jadx renames it in the output (`X.05Dx` becomes `C05Dx`; a comment gives the original).
- A nested class is `Foo$Bar`, or `Foo.Bar` when jadx recognises it as nested.
- From smali, a class comes without its nested classes. Write each to its own `.smali` file and pass them all
  after the options; jadx folds them into the outer class.
- One class alone lacks everything outside it: other classes are not inlined, a few types and casts are guessed,
  and some variables and renames differ. On 24 test classes no method failed that worked from the full DEX file, and
  the smallest came out the same. Check a doubtful cast or type in the smali.

If that context matters, or dexscope cannot write the class as smali, use the class's DEX file. The `# dex:` line of
`dexscope inspect-class` names it. In the recipe, replace the `dexscope smali` line with
`unzip -p "$APK" classes2.dex > "$TMP/c.dex" &&` and pass `$TMP/c.dex`. Superclasses in other DEX files are still missing.

## When a method fails

`Method not decompiled` in the output: try these in order, each into a file of its own.

1. `--show-bad-code`: structured Java that may be wrong.
2. `-m simple`: Java statements with `goto`; follows the bytecode, and the easiest to trust.
3. `-m fallback`: raw instructions; `dexscope inspect-method` is usually clearer.

## Several classes

Write each class to its own `.smali` file and run jadx once with `-d "$OUT/pkg"` in place of the two
`--single-class` options, listing all the files. Ten classes took 1.3 s and 270 MB. Decompiling the whole DEX file they
came from took 80 s (`-j 2`) to 112 s (`-j 1`), 2.2 GB, and wrote 10,682 files.
