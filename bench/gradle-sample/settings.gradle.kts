rootProject.name = "fscache-bench"

include("core", "module-a", "module-b", "module-c")

val cacheUrl: String? = providers.gradleProperty("cacheUrl").orNull

if (cacheUrl != null) {
    buildCache {
        local {
            isEnabled = false // force every hit through the remote FosterStack Cache
        }
        remote<HttpBuildCache> {
            url = uri(cacheUrl)
            isPush = true
            isAllowInsecureProtocol = true
        }
    }
}
