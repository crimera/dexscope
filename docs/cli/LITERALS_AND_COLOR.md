# Integer literals and color search

## Integer anchors

```bash
dexscope anchors app.apk --int 0xff0c1014
```

Queries that fit in 32 bits search both the sign-extended and zero-extended
64-bit forms. Integer hits include the matched `literal`, `width_bits`, and
`opcode`. Values outside the 32-bit range remain exact 64-bit queries.

## Color search

```bash
dexscope color app.apk '#0C1014'
dexscope --json color app.apk 0xFF0C1014 --limit 100
```

Colors accept `#RRGGBB`, `#AARRGGBB`, and `0xAARRGGBB`; omitted alpha defaults
to `FF`. Results are grouped into narrow integer constants, wide raw values,
Compose packed sRGB values and build patterns, matching strings, array payload
elements, color resources, and style items. Resource matches include their
configuration qualifiers; `@color` references are followed before comparing
values. `--limit` caps each result group, and `--table` selects compact table
output.
