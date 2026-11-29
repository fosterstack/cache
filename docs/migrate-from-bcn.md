# Migrate off Build Cache Node in 30 minutes

Gradle Inc. has deprecated the free, standalone Develocity Build Cache Node.
There is no further distribution, support or update after **December 31, 2026**
([official notice][bcn-eol]). If you run the free `gradle/build-cache-node`
image with open-source Gradle, FosterStack Cache replaces it. It speaks the
same protocol and you host it the same way.

[bcn-eol]: https://docs.develocity.ai/bcn/21.2/

## There is no data to migrate

A build cache can be rebuilt from your sources. If it is empty, down or
unreachable, your builds get slower, and nothing is lost or wrong. So moving
means starting the new server, pointing Gradle at it and retiring the old one.
Your first build afterwards fills the new cache.

That holds for availability only. A cache that returns wrong bytes is a
different problem, and it is the subject of the next section.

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
server has at most these two logins and does not identify individual writers.

## Step by step

**1. Start FosterStack Cache.**

```sh
docker run -d -p 127.0.0.1:8080:8080 -v fscache-data:/home/nonroot ghcr.io/fosterstack/cache:latest
```

This listens on this machine only. For a server your team or CI shares, use the
Basic Auth example in [One-command Docker deploy](docker-deploy.md#a-slightly-more-real-deployment-docker-compose).
The volume mounts at `/home/nonroot`, not `/data`; the
[Docker page](docker-deploy.md#the-one-command) says why.

Without Docker, [install the Linux binary](install.md) and run it under systemd.
We publish Linux archives only, for amd64 and arm64.

**2. Change the URL in your Gradle config.** Wherever `settings.gradle(.kts)`
points at your Build Cache Node, change only the URL. The protocol is the same
`HttpBuildCache`; [Gradle setup](gradle.md) has the full configuration.

```kotlin
buildCache {
    remote<HttpBuildCache> {
        url = uri("https://your-new-fosterstack-cache-url/")
        isPush = true
    }
}
```

**3. Check that it works.** Run the build twice:

```sh
./gradlew clean build --build-cache
```

On the second run, `FROM-CACHE` appears next to cached tasks.

**4. Retire the old container.** There is nothing to export.

## Why move before December 31

The Build Cache Node image no longer gets fixes, so its list of known
vulnerabilities only grows. A pipeline that scans images and fails on known
vulnerabilities will start flagging it before the end-of-life date. Moving now
lets you pick the day.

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
- **Purging** means recreating the storage: `docker compose down -v && docker
  compose up -d`, or deleting the volume claim on Kubernetes. See
  [Resetting the cache](docker-deploy.md#resetting-the-cache).

### What you get

All of this is in the free MIT-licensed server:

- Eviction of the least recently used entries once the cache reaches a size
  limit you set, so nobody has to manage disk space by hand.
- Prometheus metrics.
- Maven support in the same server ([Maven setup](maven.md)).
- Images and release files you can check yourself, with no account:
  [Verify our images](verify-images.md) and
  [Scanning FosterStack in your compliance pipeline](scanning.md).
- A FIPS 140-3 image for regulated environments; [FIPS 140-3](fips.md) says
  what it covers and what it does not.

v0.3 is free. The paid tiers are described, not sold; see
[what you get, and what you don't yet](../README.md#what-you-get-and-what-you-dont-yet).
