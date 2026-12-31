import org.gradle.jvm.tasks.Jar
import org.gradle.jvm.toolchain.JavaLanguageVersion
import java.security.MessageDigest

plugins {
    kotlin("jvm") version "2.4.10"
    application
}

group = "app.dexscope"
// Releases pass -PreleaseVersion from the git tag; see scripts/package-macos.sh.
version = providers.gradleProperty("releaseVersion").getOrElse("0.0.0-dev")

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

application {
    mainClass.set("app.dexscope.analysis.DexscopeMainKt")
}

dependencies {
    // Model Context Protocol SDK (for shared schema definitions)
    implementation(platform("io.modelcontextprotocol.sdk:mcp-bom:2.0.1"))
    implementation("io.modelcontextprotocol.sdk:mcp") {
        exclude(group = "io.modelcontextprotocol.sdk", module = "mcp-json-jackson3")
    }
    implementation("io.modelcontextprotocol.sdk:mcp-json-jackson2")
    implementation("com.networknt:json-schema-validator:2.0.4")

    // Dalvik bytecode analysis and complete class disassembly
    implementation(libs.smali.dexlib2)
    implementation(libs.smali.baksmali)
    constraints {
        // Jadx 1.5.0 requests 3.0.5; keep its smali modules on one official release.
        implementation(libs.smali.baksmali)
        implementation(libs.smali.util)
    }
    implementation("com.github.REAndroid:ARSCLib:V1.4.0")

    // On-demand Jadx single-class decompiler
    implementation("io.github.skylot:jadx-core:1.5.0")
    implementation("io.github.skylot:jadx-dex-input:1.5.0")

    // Embedded SQLite for persistent fast index cache
    implementation("org.xerial:sqlite-jdbc:3.47.1.0")

    // Small deterministic DEX fixtures for isolated V3 storage tests.
    testImplementation("com.android.tools.smali:smali:3.0.10")
    testImplementation(libs.smali.util)
    testImplementation("org.jcommander:jcommander:1.85")
    testImplementation(kotlin("test"))
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")

    // Coroutines & JSON serialization
    implementation("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.10.2")
    implementation("com.fasterxml.jackson.module:jackson-module-kotlin:2.18.2")
    implementation("ch.qos.logback:logback-classic:1.5.16")
}

tasks.test {
    useJUnitPlatform()
}

tasks.jar {
    manifest {
        attributes["Main-Class"] = "app.dexscope.analysis.DexscopeMainKt"
        attributes["Implementation-Version"] = project.version.toString()
    }
    archiveFileName.set("dexscope.jar")
    duplicatesStrategy = DuplicatesStrategy.EXCLUDE
    from(configurations.runtimeClasspath.get().map { if (it.isDirectory) it else zipTree(it) })
}

val jlinkModules = listOf(
    "java.se",
    "jdk.crypto.ec",
    "jdk.unsupported",
    "jdk.zipfs",
).joinToString(",")

val jlinkDistribution = layout.buildDirectory.dir("install/dexscope-jlink")
val jlinkRuntimeDirectory = jlinkDistribution.map { it.dir("runtime") }
val java17Launcher = javaToolchains.launcherFor {
    languageVersion.set(JavaLanguageVersion.of(17))
}
val fatJar = tasks.named<Jar>("jar").flatMap { it.archiveFile }

val singleFileDistribution = layout.buildDirectory.file("distributions/dexscope")
val singleFileTemplate = layout.projectDirectory.file("packaging/dexscope-single-file")

/** Builds one self-extracting shell launcher containing the application fat JAR. */
tasks.register("singleFileDist") {
    group = "distribution"
    description = "Builds a single-file dexscope launcher with a Java runtime guard."
    dependsOn(tasks.named("jar"))
    inputs.file(fatJar)
    inputs.file(singleFileTemplate)
    outputs.file(singleFileDistribution)

    doLast {
        val jarFile = fatJar.get().asFile
        val digest = MessageDigest.getInstance("SHA-256")
        jarFile.inputStream().buffered().use { input ->
            val buffer = ByteArray(DEFAULT_BUFFER_SIZE)
            while (true) {
                val count = input.read(buffer)
                if (count < 0) break
                digest.update(buffer, 0, count)
            }
        }
        val cacheKey = digest.digest().joinToString("") { byte ->
            "%02x".format(byte.toInt() and 0xff)
        }
        val template = singleFileTemplate.asFile.readText()
            .replace("__DEXSCOPE_CACHE_KEY__", cacheKey)
            .replace("__DEXSCOPE_VERSION__", project.version.toString())
        val launcher = singleFileDistribution.get().asFile
        launcher.parentFile.mkdirs()
        launcher.outputStream().buffered().use { output ->
            output.write(template.toByteArray(Charsets.UTF_8))
            output.write('\n'.code)
            jarFile.inputStream().buffered().use { input -> input.copyTo(output) }
        }
        check(launcher.setExecutable(true, false)) {
            "Could not make the single-file launcher executable at ${launcher.absolutePath}"
        }
    }
}

val installServer = tasks.register<org.gradle.api.tasks.Copy>("installServer") {
    group = "distribution"
    description = "Installs the single-file dexscope server launcher to ~/.local/bin/dexscope-server."
    dependsOn(tasks.named("singleFileDist"))
    from(singleFileDistribution)
    into(File(System.getProperty("user.home"), ".local/bin"))
    rename { "dexscope-server" }
    filePermissions {
        user {
            read = true
            write = true
            execute = true
        }
        group {
            read = true
            execute = true
        }
        other {
            read = true
            execute = true
        }
    }
}

tasks.register("installSingleFileDist") {
    group = "distribution"
    description = "Installs the single-file dexscope server launcher to ~/.local/bin/dexscope-server."
    dependsOn(installServer)
}

val install = tasks.register("install") {
    group = "distribution"
    description = "Builds and installs both dexscope (native Rust client) and dexscope-server to ~/.local/bin."
    dependsOn(tasks.named("installNativeClient"), installServer)
}

tasks.register<org.gradle.api.tasks.Exec>("buildNativeClient") {
    group = "build"
    description = "Compiles the native Rust dexscope client."
    workingDir = layout.projectDirectory.dir("client-native").asFile
    commandLine("cargo", "build", "--release")
}

tasks.register<org.gradle.api.tasks.Copy>("installNativeClient") {
    group = "distribution"
    description = "Installs the native dexscope client to ~/.local/bin/dexscope."
    dependsOn("buildNativeClient")
    from(layout.projectDirectory.file("client-native/target/release/client-native"))
    into(File(System.getProperty("user.home"), ".local/bin"))
    rename { "dexscope" }
    // macOS kills a binary that was overwritten in place while a daemon runs it, so write a new file.
    val installed = File(System.getProperty("user.home"), ".local/bin/dexscope")
    doFirst { installed.delete() }
    filePermissions {
        user {
            read = true
            write = true
            execute = true
        }
        group {
            read = true
            execute = true
        }
        other {
            read = true
            execute = true
        }
    }
}
val jlinkName = if (System.getProperty("os.name").startsWith("Windows", ignoreCase = true)) {
    "jlink.exe"
} else {
    "jlink"
}
val jlinkExecutable = java17Launcher.get().executablePath.asFile.parentFile.resolve(jlinkName)

val jlinkRuntime = tasks.register<org.gradle.api.tasks.Exec>("jlinkRuntime") {
    group = "distribution"
    description = "Builds the bundled Java runtime for dexscope."
    dependsOn(tasks.named("jar"))
    inputs.property("javaHome", java17Launcher.get().metadata.installationPath.asFile.absolutePath)
    inputs.property("modules", jlinkModules)
    outputs.dir(jlinkRuntimeDirectory)
    commandLine(
        jlinkExecutable.absolutePath,
        "--add-modules", jlinkModules,
        "--strip-debug",
        "--no-header-files",
        "--no-man-pages",
        "--compress=2",
        "--output", jlinkRuntimeDirectory.get().asFile.absolutePath,
    )

    doFirst {
        check(jlinkExecutable.isFile) { "Java 17 jlink was not found at ${jlinkExecutable.absolutePath}" }
        val output = jlinkRuntimeDirectory.get().asFile
        if (output.exists()) check(output.deleteRecursively()) {
            "Could not remove previous jlink runtime at ${output.absolutePath}"
        }
    }
}

/** Builds a self-contained POSIX distribution with a bundled Java runtime. */
tasks.register("jlinkDist") {
    group = "distribution"
    description = "Builds the dexscope distribution with a bundled Java runtime."
    dependsOn(jlinkRuntime)
    inputs.file(fatJar)
    inputs.file(layout.projectDirectory.file("packaging/dexscope-jlink"))
    outputs.dir(jlinkDistribution)

    doLast {
        val output = jlinkDistribution.get().asFile
        project.copy {
            from(fatJar)
            into(output.resolve("lib"))
            rename { "dexscope.jar" }
        }
        project.copy {
            from(layout.projectDirectory.file("packaging/dexscope-jlink"))
            into(output.resolve("bin"))
            rename { "dexscope" }
        }
        val launcher = output.resolve("bin/dexscope")
        check(launcher.setExecutable(true, false)) {
            "Could not make the jlink launcher executable at ${launcher.absolutePath}"
        }
    }
}

tasks.register("installJlinkDist") {
    group = "distribution"
    description = "Builds the installable dexscope distribution with a bundled Java runtime."
    dependsOn(tasks.named("jlinkDist"))
}
