# Android builds

An Android project is a Gradle build, so it uses the cache exactly as any Gradle build does. Turn the build
cache on and point it at your server, once, for every module.

## 1. Point the build at the cache

```properties
# gradle.properties
org.gradle.caching=true
```

In `settings.gradle.kts`:

```kotlin
// FosterStack Cache — remote Gradle build cache.
// https://github.com/fosterstack/cache
buildCache {
    remote<HttpBuildCache> {
        url = uri("https://cache.example.com/")
        isPush = true
        credentials {
            username = "gradle"
            password = System.getenv("FSCACHE_PASSWORD")
        }
    }
}
```

Set `FSCACHE_PASSWORD` wherever the build starts: your shell, your CI job, or Android Studio. If it is missing, the
build still succeeds, but without the cache.

This is the same block as in [Gradle setup](gradle.md), which explains each line, how to try the cache without
HTTPS, and how to let only CI write to it.

## 2. Check that it is used

Build, clean, then build again:

```sh
./gradlew assembleDebug
./gradlew clean
./gradlew assembleDebug
```

On the second build, tasks served by the cache say `FROM-CACHE`:

```text
> Task :app:compileDebugKotlin FROM-CACHE
> Task :app:processDebugResources FROM-CACHE
> Task :app:dexBuilderDebug FROM-CACHE
```

Gradle also keeps a local cache on your machine, which serves hits too. To be sure the hits come from the server,
follow [Check that it is used](gradle.md#6-check-that-it-is-used) in the Gradle setup.

## What to expect from an Android build

Even the first build of a project with several modules can show a few `FROM-CACHE` tasks. Some tasks have the same
inputs in every module, so a later module gets the result an earlier one has just stored. That is normal.

Not every Android task can be cached. Which ones can is decided by Gradle and the Android Gradle Plugin, and it
changes between their versions. See Gradle's [Caching Android projects][gradle-android] and Android's
[Optimize your build speed][android-speed].

## What we test

We test the cache with a small Android project: an app module and two library modules, Kotlin sources, Kotlin DSL
build scripts and the Android Gradle Plugin 9.5. After a first build stores its results and its output folders are
deleted, a second build takes its Kotlin compile, resource, manifest and dex tasks from the cache, and the classes it
gets back are byte for byte the ones the first build made.

[gradle-android]: https://docs.gradle.org/current/userguide/caching_android_projects.html
[android-speed]: https://developer.android.com/build/optimize-your-build
