pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "fscache-android-bench"

include("app", "feature", "core")

// The cache URL comes from -PcacheUrl. Without it the build cache is not configured and this is an ordinary Android
// project.
val cacheUrl: String? = providers.gradleProperty("cacheUrl").orNull

if (cacheUrl != null) {
    buildCache {
        local {
            isEnabled = false // every hit goes through the remote cache
        }
        remote<HttpBuildCache> {
            url = uri(cacheUrl)
            isPush = true
            isAllowInsecureProtocol = true // the suite runs against plain http://localhost
        }
    }
}
