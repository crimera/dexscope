# Resource inspection

The legacy `res APK QUERY [QUERY ...]` command is unchanged. It continues to
resolve names and IDs using its original compact output. Use the detailed
operations when you need configuration variants, aliases, style items, or
reverse references:

```bash
dexscope res values app.apk color/igds_prism_black
dexscope res values app.apk style/IgdsPrismGrayOverrides --flatten
dexscope res refs app.apk @color/igds_prism_black
dexscope res search app.apk '#ff0c1014'
dexscope res search app.apk '#ff0c1014' --type color
```

Resource targets accept numeric IDs, `@type/name`, `type/name`, or an exact
resource name. Name-only queries that match multiple types return all matches.
With repeated APKs, pass `--apk APK ...` and then the target/value:

```bash
dexscope res values --apk old.apk --apk new.apk color/igds_prism_black
```

## Values and configurations

`res values` lists every table configuration for a resource, including the
default `()` configuration and qualifiers such as `(night)` or `(v31)`. Colors
are normalized to `#AARRGGBB`. Reference values show their `@type/name` and the
final value after following aliases; missing targets and cycles are identified
in the JSON `resolution_status` field.

For styles, each configuration includes its direct parent and direct items.
`--flatten` follows style parents and returns the inherited item set, with
child values overriding parent values. Every item includes the attribute name,
resource ID, displayed value, and resolved value where applicable.

`--json` returns `resources[].configurations[]`, with `configuration`, `value`,
`reference`, `resolved_value`, `parent`, and `items` fields. Style item records
include `attribute`, `id`, `value`, `resolved_value`, and `inherited`.

## Reverse references and value search

`res refs` reports resource-table references (scalar values, style parents,
style items, and other bags) plus typed references in decodable resource XML.
Each hit includes its source, source configuration, and location. Its JSON also
reports how many XML files were scanned or skipped.

`res search` performs an exact search across scalar resource values in every
configuration. It follows reference aliases before comparing, so the results
also include resources that resolve to the requested literal. Color matching
is case-insensitive and accepts six- or eight-digit hex colors. The reusable
Kotlin API is `ResolveResource.searchResolvedValues(apk, value, type?)`.

## Bundled layout XML in Instagram 449

Some layout values in the 449 APK are not ZIP paths. For example,
`layout/ac_transition_second_level_top_banner` stores the marker
`L|B9210|5C4|B7A6` in `resources.arsc`; the APK has no corresponding
`res/L|...` entry. The APK instead contains `assets/layouts.bin.xz`, an XZ
compressed bundle of concatenated Android binary XML documents. The marker
encodes a hexadecimal offset, document size, and CRC16. At offset `0xB9210` in
the decompressed bundle, the binary XML header declares size `0x5C4`, matching
the marker.

Because these payloads are inside the compressed bundle rather than ordinary
APK XML entries, `aapt2 dump xmltree APK --file L|B9210|5C4|B7A6` cannot locate
them. `res values` now identifies this representation and reports the bundle
asset, compression, offset, size, and CRC instead of leaving the marker
unexplained. The bundled payload is not decoded by dexscope; ordinary XML
files that remain as `res/*.xml` entries are handled by `res refs`.
