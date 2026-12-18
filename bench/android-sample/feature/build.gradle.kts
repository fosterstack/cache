plugins {
    id("com.android.library")
}

android {
    namespace = "com.fosterstack.bench.android.feature"
    compileSdk = 36
    defaultConfig {
        minSdk = 24
    }
}

dependencies {
    api(project(":core")) // Cart's public API returns Money
}
