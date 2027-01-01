# Dexscope APK Analysis Engine: Gap Solutions Specification

This specification addresses three specific operational bottlenecks and feature gaps identified during live agent Android APK analysis:
1. **Instant AndroidManifest Inspection (`dexscope manifest`)**: Eliminates the need for external `apktool` extraction to analyze deep links, intent filters, activities, and URL schemes.
2. **Advanced Class Filtering (`--super` and `--implements`) in `search-classes`**: Enables direct discovery of Android Activities, Services, ViewModels, and interface implementations.
3. **Multi-Argument / Batch Resource Resolution in `dexscope res`**: Allows resolving arbitrary lists of resource IDs in a single command and socket round-trip without bash loops.

---

## 1. Feature 1: AndroidManifest Inspection (`dexscope manifest`)

### 1.1 Problem Statement
When diagnosing routing, notification handling, or deep-link navigation failures (such as post notifications loading an infinite For You feed instead of the post view), agents currently unpack the APK using `apktool d -f -s` to read `AndroidManifest.xml`. This wastes 10-15 seconds of execution time, creates hundreds of temporary files, and dumps excessive XML into context.

### 1.2 Architectural Solution
`ARSCLib` (`com.github.REAndroid:ARSCLib`) is already bundled in `dexscope`. `ApkModule.loadApkFile(apkFile)` loads binary `AndroidManifest.xml` in **<20ms** directly from the APK archive in RAM with 0 disk writes.

### 1.3 Service Implementation (`app.dexscope.analysis.InspectManifest`)
Create `InspectManifest.kt`:
```kotlin
package app.dexscope.analysis

import com.reandroid.apk.ApkModule
import com.reandroid.arsc.chunk.xml.AndroidManifestBlock
import java.io.File
import java.nio.file.Files
import java.nio.file.Path

class InspectManifest(private val dexRepository: DexRepository) {
    data class Request(
        val apk: String,
        val targetType: TargetType = TargetType.ALL,
        val actionFilter: String? = null,
        val schemeFilter: String? = null,
        val query: String? = null,
        val format: OutputFormat = OutputFormat.COMPACT,
    )

    enum class TargetType {
        ALL, ACTIVITIES, SERVICES, RECEIVERS, SCHEMES, PACKAGE, XML
    }

    data class IntentFilterInfo(
        val actions: List<String>,
        val categories: List<String>,
        val schemes: List<String>,
        val hosts: List<String>,
        val pathPrefixes: List<String>,
        val mimeTypes: List<String>,
    )

    data class ComponentInfo(
        val type: String, // "activity", "activity-alias", "service", "receiver"
        val name: String,
        val exported: Boolean?,
        val permission: String?,
        val intentFilters: List<IntentFilterInfo>,
    )

    data class Result(
        val apk: String,
        val packageName: String,
        val versionCode: Int?,
        val versionName: String?,
        val minSdkVersion: Int?,
        val targetSdkVersion: Int?,
        val components: List<ComponentInfo>,
        val xml: String? = null,
    ) {
        fun toStructuredContent(): Map<String, Any?> = ...
    }

    fun inspect(request: Request): Result
}
```

### 1.4 Wire Protocol & CLI Integration
- **Wire Command**: `manifest`
- **Request Payload**:
  ```json
  {
    "cmd": "manifest",
    "apk": "/data/sample_1.2.3.apk",
    "args": {
      "type": "activities",
      "action": "android.intent.action.VIEW",
      "scheme": "https",
      "query": "example.com"
    }
  }
  ```
- **CLI Subcommand**:
  ```bash
  dexscope manifest <apk> [--activities] [--services] [--receivers] [--schemes] \
                        [--action ACTION] [--scheme SCHEME] [--query QUERY] [--xml]
  ```
- **Sample Compact Output**:
  ```
  package: com.example.app (versionCode=10203, versionName=1.2.3, minSdk=28, targetSdk=36)
  activity com.example.app.MainActivity (exported=true)
    intent-filter [VIEW] schemes=[https, app] hosts=[example.com]
    intent-filter [MAIN] categories=[LAUNCHER]
  activity-alias com.example.app.LinkActivity -> com.example.app.DeepLinkActivity (exported=true)
    intent-filter [VIEW, BROWSABLE] schemes=[https] hosts=[example.com] paths=[/item/*]
  ```

---

## 2. Feature 2: Advanced Class Filtering (`--super` and `--implements`)

### 2.1 Problem Statement
When locating Android components or architectural boundaries in heavily obfuscated APKs, searching by class name substring often misses obfuscated classes. However, `dexlib2` retains exact inheritance and interface metadata in `ClassDef.superclass` and `ClassDef.interfaces`.

### 2.2 Solution in `SearchClasses.kt`
Extend `SearchClasses.Request`:
```kotlin
data class Request(
    val apk: String,
    val packageFilter: String? = null,
    val query: String? = null,
    val superclassFilter: String? = null,
    val interfaceFilter: String? = null,
    val limit: Int = DEFAULT_LIMIT,
    val cursor: String? = null,
    val format: OutputFormat = OutputFormat.COMPACT,
)
```

In `SearchClasses.search()`:
- `superclassFilter`: Matches against `classDef.superclass`. Both descriptors are normalized (support `android.app.Activity`, `Landroid/app/Activity;`, or simple name `Activity`).
- `interfaceFilter`: Matches against any interface in `classDef.interfaces` (normalized).

### 2.3 CLI Integration
In `bin/dexscope search-classes`:
```bash
dexscope search-classes <apk> [--prefix PREFIX] [--query QUERY] \
                            [--super SUPERCLASS] [--implements INTERFACE]
```
Example:
```bash
# Find all activities in the APK
dexscope search-classes /data/sample_1.2.3.apk --super android.app.Activity | head -n 20

# Find all classes implementing custom interface
dexscope search-classes /data/sample_1.2.3.apk --implements Lcom/example/Task;
```

`--name TEXT` finds classes by their original name, also in obfuscated apps, where the code still has it (`toString`,
serializers, enums, `lateinit`), and classes that kept their name. It ignores case, treats `.`, `/` and `$` as the same,
lists exact names first, and combines with the other filters. Rows show a recovered name as `~Name`, or `~?Name` when
it is less sure.

---

## 3. Feature 3: Multi-Argument Batch Resource Resolution (`dexscope res`)

### 3.1 Problem Statement
Agents needing to resolve multiple resource IDs (e.g. mapping 6-10 drawer icons or preference IDs) had to write bash `for` loops that spawned repeated processes and sockets.

### 3.2 Solution in `ResolveResource.kt` & `DaemonServer.kt`
Support resolving multiple IDs or names in a single operation against the loaded `TableBlock`.

In `ResolveResource.kt`:
```kotlin
data class BatchRequest(
    val apk: String,
    val queries: List<String>,
    val by: By = By.AUTO,
    val matchMode: MatchMode = MatchMode.EXACT,
    val type: String? = null,
)

data class BatchResult(
    val apk: String,
    val results: List<Resource>,
    val unmapped: List<String>,
)
```

In `DaemonServer.kt`:
Accept either `query` (single string) or `queries` (list of strings). If multiple are provided, resolve all of them and stream back all matching resources.

In `bin/dexscope`:
Update `res` parser:
```python
resource = commands.add_parser("res", help="resolve Android resource IDs or names")
resource.add_argument("apk")
resource.add_argument("queries", nargs="+", help="one or more resource IDs (hex/decimal) or names")
```
Single command execution:
```bash
dexscope res /data/sample_1.2.3.apk 0x7f040001 0x7f040002 0x7f140451 0x7f14044d
```
Output:
```
0x7f040001 com.example.app:attr/SharedValueId
0x7f040002 com.example.app:attr/SharedValueColor
0x7f140451 com.example.app:string/settings
0x7f14044d com.example.app:string/help
```

---

## 4. Work Distribution for Codex Workers

- **`manifest-worker`**:
  - Implement `InspectManifest.kt` in `src/main/kotlin/app/dexscope/analysis/InspectManifest.kt`.
  - Wire into `DaemonServer.kt` (`dispatchManifest`).
  - Wire into `bin/dexscope` (`dexscope manifest`).
- **`query-worker`**:
  - Implement `--super` and `--implements` in `SearchClasses.kt` and `DaemonServer.kt`.
  - Implement batch `queries` in `ResolveResource.kt` and `DaemonServer.kt`.
  - Update `bin/dexscope` (`search-classes` args and `res` multi-arg).
