# Maven setup

FosterStack Cache works with the [Apache Maven Build Cache Extension][mvn-ext]
in its remote HTTP mode. We maintain the server. The extension is Apache's, so
a low hit rate on one project is usually a matter of the extension's own
settings for that project (see "Who supports what" below).

[mvn-ext]: https://maven.apache.org/extensions/maven-build-cache-extension/

## 1. Enable the extension

In `.mvn/extensions.xml` (create the file if it doesn't exist):

```xml
<extensions>
  <extension>
    <groupId>org.apache.maven.extensions</groupId>
    <artifactId>maven-build-cache-extension</artifactId>
    <version>1.2.3</version> <!-- pinned: upstream -->
  </extension>
</extensions>
```

Check [Maven Central](https://search.maven.org/artifact/org.apache.maven.extensions/maven-build-cache-extension)
for the current version. We test against extension versions 1.2.0 and 1.2.3 on every
change, and we make no claim about other versions.

## 2. Point it at your FosterStack Cache server

Create `.mvn/maven-build-cache-config.xml`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<cache xmlns="http://maven.apache.org/BUILD-CACHE-CONFIG/1.0.0"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xsi:schemaLocation="http://maven.apache.org/BUILD-CACHE-CONFIG/1.0.0 https://maven.apache.org/xsd/build-cache-config-1.0.0.xsd">
  <configuration>
    <enabled>true</enabled>
    <!-- FosterStack Cache — remote Maven build cache.
         https://github.com/fosterstack/cache
         Default @id is "cache" if omitted -->
    <remote enabled="true" id="fosterstack-cache" saveToRemote="true">
      <url>https://cache.example.com</url>
    </remote>
  </configuration>
</cache>
```

Keep the comment. A build cache pointing at an unfamiliar host looks like data
exfiltration to a reviewer who has no context, and the comment explains it.

`<remote>` must sit inside `<configuration>` (as a sibling Maven aborts with
"Unrecognised tag: 'remote'"), and `saveToRemote="true"` is what makes this
build upload: without it the extension only reads from the remote and nothing
is ever stored.

Replace `https://cache.example.com` with your server's URL, with no trailing
slash: the extension adds its own `/`, so a trailing slash shows up as `//`.

## 3. Credentials (if Basic Auth is enabled on your server)

In `~/.m2/settings.xml` (or your CI system's equivalent), matching the
`id` you chose above:

```xml
<settings>
  <servers>
    <server>
      <id>fosterstack-cache</id>
      <username>maven</username>
      <password>your-password-or-CI-secret</password>
    </server>
  </servers>
</settings>
```

The `<server>` `id` must match the `<remote id="...">` from step 2. If
your server has no login (`FSCACHE_USERNAME` and `FSCACHE_PASSWORD` unset, the
default), skip this step. Use plain `http://` only on a network you trust,
because the login is sent with every request.

Behind a company proxy? See [Gradle and Maven behind a company proxy](client-proxy.md).

## 4. Build

```sh
mvn install
```

The first run fills the cache. Later runs from a clean checkout (or
`mvn clean install`) show cache hits in the build log for unchanged modules.

The extension also keeps a local cache in `~/.m2/build-cache`, and deleting a
project's `target` folder does not clear it. A rebuild can therefore be served
locally without touching the server. To force a restore from the server, delete
`~/.m2/build-cache`. To confirm the server served a hit, watch its own counter,
`fscache_cache_hits_total` on `/metrics`, or the hit count on `/statusz`.

## Who supports what

We maintain the server: the protocol, logins, eviction and metrics. The
extension is Apache's project. How often it recognises an unchanged module
depends on its own project settings (skip rules and which files count as
inputs), and it varies the same way against any remote cache. If your hit rate
looks wrong, start with the extension's [configuration reference][mvn-ext].

What the server answers to each request, and why a request is refused: [server responses](server-responses.md).
