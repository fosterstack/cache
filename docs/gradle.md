# Gradle setup

FosterStack Cache implements Gradle's documented [`HttpBuildCache`][gradle-http]
protocol: a plain `GET` and `PUT` over HTTP. The
settings below are standard Gradle, pointed at your own server.

[gradle-http]: https://docs.gradle.org/current/userguide/build_cache.html

Android builds use the same setup: see [Android builds](android.md).

## 1. Turn the build cache on

The `buildCache` block says where the cache is. It does not turn caching on. Without
this line your builds run as before and nothing tells you why:

```properties
# gradle.properties
org.gradle.caching=true
```

You can also pass `--build-cache` on each run.

## 2. Point it at your server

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

Or in `settings.gradle` (Groovy):

```groovy
// FosterStack Cache — remote Gradle build cache.
// https://github.com/fosterstack/cache
buildCache {
    remote(HttpBuildCache) {
        url = 'https://cache.example.com/'
        push = true
        credentials {
            username = 'gradle'
            password = System.getenv('FSCACHE_PASSWORD')
        }
    }
}
```

Keep the comment. A build cache pointing at an unfamiliar host looks like data
exfiltration to a reviewer who has no context, and the comment explains it.

Keep the trailing slash on the URL. Gradle appends the cache key to it.

Always include the `credentials` block. A server with no login ignores the
extra header, so the same file works against a test server and a production
one. A server with a login and a client without credentials answers `401`
(see section 5).

## 3. Trying it out without TLS

Use `https://` in real deployments. Either put a proxy or load balancer in
front of the server, or have the server do it with `FSCACHE_TLS_CERT` and
`FSCACHE_TLS_KEY` (see the [configuration table](../README.md#build-and-run-from-source);
the files are read only at startup, so a new certificate needs a restart). Gradle
sends your login with every request, so over plain HTTP it travels in the
clear.

For a throwaway test, Gradle refuses plain HTTP unless you opt in. The one
exception is the loopback address `127.0.0.1` (the name `localhost` is
refused too; see the local-only quickstart below):

> ```kotlin
> // TEST RIG ONLY — not a deployment configuration.
> buildCache {
>     remote<HttpBuildCache> {
>         url = uri("http://203.0.113.10:8080/")
>         isAllowInsecureProtocol = true
>         isPush = true
>         credentials {
>             username = "gradle"
>             password = System.getenv("FSCACHE_PASSWORD")
>         }
>     }
> }
> ```
>
> - Over plain HTTP anyone on the network path can read the password, and with
>   it put wrong outputs into your builds. Use a throwaway password, test, and
>   tear the server down.
> - Spring sample projects such as `spring-petclinic` fail any build that
>   contains an `http://` URL, including this one, through their `nohttp`
>   checkstyle rule. Use TLS, or disable the `checkstyleNohttp` task for the
>   test.

Behind a company proxy? See [Gradle and Maven behind a company proxy](client-proxy.md).

## 4. Push or pull only

`isPush = true` suits a private cache with no untrusted writers. To let only CI
fill the cache while developer machines read from it:

```kotlin
isPush = System.getenv("CI") != null
```

This is a choice the client makes. It does not stop a client that holds the
read-write login from writing. To give someone read access only, use the
read-only login described in [server responses](server-responses.md).

## 5. Credentials that stop working on Monday

`System.getenv` reads the environment of the shell or IDE that starts the build.
If `FSCACHE_PASSWORD` is missing there, for example after a reboot or in a new
terminal, the build runs without credentials. The build still succeeds. Gradle
prints this at the default log level and switches the remote cache off for that
build:

```text
Could not load entry <key> from remote build cache: Loading entry from 'http://127.0.0.1:8080/<key>' response status 401: Unauthorized
The remote build cache was disabled during the build due to errors.
```

A password you keep in `~/.gradle/gradle.properties` (never the project's, and
never committed) does not depend on the shell:

```properties
# ~/.gradle/gradle.properties
fscachePassword=...
```
```kotlin
password = providers.gradleProperty("fscachePassword").orNull
```

If a build still reports `401` after you fix the password, run `./gradlew --stop`
to start a fresh daemon.

Gradle's local cache keeps serving hits while the remote is rejecting you, so a
build can look fast and still not use the server. The `401` line is how you
notice. What the server answers to each request, and why: [server responses](server-responses.md).

## 6. Check that it is used

Run the build twice with `./gradlew clean build --build-cache`. On the second run, look
for `FROM-CACHE` next to tasks and the `X from cache` line in the summary. Not
every task can be cached, so a low count is not necessarily a failure.

`FROM-CACHE` alone does not prove the server works, because Gradle's local cache
is on by default and serves hits too. To test the server, empty the local cache
first:

```sh
rm -rf ~/.gradle/caches/build-cache-1
./gradlew --stop
./gradlew clean build --build-cache -i
```

Or set `buildCache { local { isEnabled = false } }` for the test.

On the server, watch the counters move:

```sh
curl -s http://cache.example.com:8080/metrics | grep -E 'fscache_cache_(hits|misses)_total'
```

`/metrics` and `/healthz` need no login even when the server has one, so a
Prometheus scraper needs no credentials. `/statusz` does need it. It shows hits
and misses, cache size against its cap and entry count, in a browser or as JSON
to `curl`.

To check that the login works, send a wrong password. A `401` means the
credentials were refused, and a `404` means they were accepted and the key is
not stored:

```sh
curl -s -o /dev/null -w '%{http_code}\n' -u gradle:wrong-password \
  http://cache.example.com:8080/some-key    # must print 401
```

Gradle may suggest enabling the "configuration cache". That is a different,
local feature and has no effect on the remote cache.

## Local-only quickstart

Start the server with a password of your own, and run Gradle from the same
shell so it reads the same `FSCACHE_PASSWORD`:

```sh
export FSCACHE_PASSWORD=change-me
docker run -d -p 127.0.0.1:8080:8080 \
  -e FSCACHE_USERNAME=gradle -e FSCACHE_PASSWORD ghcr.io/fosterstack/cache:latest
```

```kotlin
// FosterStack Cache — local-only test, loopback address.
buildCache {
    remote<HttpBuildCache> {
        url = uri("http://127.0.0.1:8080/")
        credentials {
            username = "gradle"
            password = System.getenv("FSCACHE_PASSWORD")
        }
        isPush = true
    }
}
```

Use the address `127.0.0.1`, not `localhost`. Gradle refuses plain `http://localhost` but
accepts the loopback address, so `isAllowInsecureProtocol` is not needed here.
For any other plain-HTTP host, use `https://` or set
`isAllowInsecureProtocol = true` as in section 3.

## Moving from the Build Cache Node

If you run Gradle's `gradle/build-cache-node` image, see
[Migrate off Build Cache Node in 30 minutes](migrate-from-bcn.md).
