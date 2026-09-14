rootProject.name = "dexscope"

pluginManagement {
    repositories {
        gradlePluginPortal()
        mavenCentral()
        google()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.PREFER_SETTINGS)
    repositories {
        mavenCentral()
        google()
        maven {
            url = uri("https://jitpack.io")
            content {
                includeGroup("com.github.REAndroid")
            }
        }
    }
}
