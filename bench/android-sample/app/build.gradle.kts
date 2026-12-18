plugins {
    id("com.android.application")
}

android {
    namespace = "com.fosterstack.bench.android.app"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.fosterstack.bench.android.app"
        minSdk = 24
        targetSdk = 36
        versionCode = 1
        versionName = "1.0"
    }
}

dependencies {
    implementation(project(":feature"))
}
