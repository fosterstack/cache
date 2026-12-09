# Migrate off Build Cache Node in 30 minutes

Gradle Inc. has deprecated the free, standalone Develocity Build Cache Node.
Its [user manual][bcn-manual] says: "its support ends with the Develocity 2027.1
release." Gradle's [compatibility page][bcn-compat] adds that the node "will no
longer be distributed, supported or available starting with Develocity 2027.1."
If you run the free `gradle/build-cache-node` image with open-source Gradle,
FosterStack Cache replaces it. It speaks the same protocol and you host it the
same way.

[bcn-manual]: https://docs.develocity.ai/bcn/21.2/
[bcn-compat]: https://docs.develocity.ai/2026.2/miscellaneous/compatibility/

## There is no data to migrate

A build cache can be rebuilt from your sources. If it is empty, down or
unreachable, your builds get slower, and nothing is lost or wrong. So moving
means starting the new server, pointing Gradle at it and retiring the old one.
Your first build afterwards fills the new cache.

That is true of a cache that is empty, down or unreachable. A cache that serves
wrong build outputs is a different problem, and the next section covers it.

## Who may write to your cache

Anything that can write to the cache can change what later builds use as task
outputs, so treat it as part of your supply chain.

- Turn on Basic Auth (`FSCACHE_USERNAME` and `FSCACHE_PASSWORD`) anywhere
  untrusted parties could reach the port.
- Share that read-write login only with CI and developers you already trust to
  change your code.
- Give everyone else the read-only login (`FSCACHE_RO_USERNAME` and
  `FSCACHE_RO_PASSWORD`). It can read entries and gets `403` on any write.

`isPush = false` in a Gradle config is the client choosing not to upload. It is
not a permission, and any client with the read-write login can still write. The
server knows only these two logins, or none, and does not tell individual
writers apart.

## Step by step

**1. Start FosterStack Cache.**

```sh
docker run -d --name fscache -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot ghcr.io/fosterstack/cache:latest
```

This listens on this machine only. For a server your team or CI shares, use the
Basic Auth example in [One-command Docker deploy](docker-deploy.md#a-slightly-more-real-deployment-docker-compose).

Without Docker, [install the Linux binary](install.md) and run it under systemd.
We publish Linux archives only, for amd64 and arm64.

**2. Change the URL in your Gradle config.** Wherever `settings.gradle(.kts)`
points at your Build Cache Node, change the URL to the server you started. The
protocol is the same `HttpBuildCache`; [Gradle setup](gradle.md) has the full
configuration.

For the server from step 1, on this machine:

```kotlin
buildCache {
    remote<HttpBuildCache> {
        url = uri("http://127.0.0.1:8080/")
        isPush = true
    }
}
```

For a shared server with Basic Auth, use its `https://` address, port
included, and its login. The
[Docker Compose deploy](docker-deploy.md#a-slightly-more-real-deployment-docker-compose)
serves on port 8080:

```kotlin
buildCache {
    remote<HttpBuildCache> {
        url = uri("https://cache.example.com:8080/")
        isPush = true
        credentials {
            username = "gradle"
            password = System.getenv("FSCACHE_PASSWORD")
        }
    }
}
```

Replace `gradle` with the username the server was started with
(`FSCACHE_USERNAME`), and set `FSCACHE_PASSWORD` to its password in the
environment that starts the build.

**3. Check that it works.** Run the build twice:

```sh
./gradlew clean build --build-cache
```

On the second run, `FROM-CACHE` appears next to cached tasks. Gradle's local
cache can show `FROM-CACHE` by itself, so this alone does not prove the new
server works. [Gradle setup, section 6](gradle.md#6-check-that-it-is-used) has
a check that reaches the server.

**4. Retire the old container.** There is nothing to export.

## Why move now

Gradle has said that support for the Build Cache Node ends with the Develocity
2027.1 release (see the sources at the top of this page). Moving now lets you
pick the day instead of having it picked for you.

## What changes

### What you give up

The Build Cache Node had a small web page with status, settings and a purge
button. FosterStack Cache has no settings page, on purpose. You set it with
environment variables only, so the running server always matches the
deployment files in your repository, and nobody who finds the port can change
it. In its place:

- **`/statusz`** shows version, uptime, cache size against its cap, entry count
  and hit and miss counts, in a browser or as JSON. It asks for the login when
  the server has one.
- **`/metrics`** serves Prometheus metrics. This repository includes a
  [Grafana dashboard](grafana-dashboard.json).
- **Purging** means removing the cache's data and starting the server again.
  [Resetting the cache](docker-deploy.md#resetting-the-cache) has the steps
  for Docker, Docker Compose and Kubernetes.

### What you get

All of this is in the free MIT-licensed server:

- Eviction of the least recently used entries once the cache reaches a size
  limit, so nobody has to manage disk space by hand. There is no limit by
  default: set one in bytes with `FSCACHE_MAX_BYTES`.
- Prometheus metrics.
- Maven support in the same server ([Maven setup](maven.md)).
- Images and release files you can check yourself, with no account:
  [Verify a release](verify-release.md) and
  [Scanning FosterStack in your compliance pipeline](scanning.md).
- A FIPS 140-3 image for regulated environments; [FIPS 140-3](fips.md) says
  what it covers and what it does not.

v0.3 is free. The paid tiers are described, not sold; see
[what you get, and what you don't yet](../README.md#what-you-get-and-what-you-dont-yet).
