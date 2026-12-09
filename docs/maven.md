# Maven setup

FosterStack Cache works with the [Apache Maven Build Cache Extension][mvn-ext]
in its remote HTTP mode. The extension is Apache's, so
a low hit rate on one project is usually a matter of the extension's own
settings for that project (see "Who supports what" below).

[mvn-ext]: https://maven.apache.org/extensions/maven-build-cache-extension/

## 1. Enable the extension

The extension goes in `.mvn/extensions.xml`. If the file does not exist, create
it with the block below. If it exists, add only the `<extension>` element inside
its `<extensions>` element.

```xml
<extensions>
  <extension>
    <groupId>org.apache.maven.extensions</groupId>
    <artifactId>maven-build-cache-extension</artifactId>
    <version>1.2.3</version> <!-- pinned: upstream -->
  </extension>
</extensions>
```

The block uses 1.2.3, the newest version we have tested. We have also tested 1.2.0. <!-- pinned: upstream -->
[Maven Central](https://search.maven.org/artifact/org.apache.maven.extensions/maven-build-cache-extension)
lists every version.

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

`<remote>` must sit inside `<configuration>`. If you put it next to
`<configuration>` instead, Maven stops with "Unrecognised tag: 'remote'".

`saveToRemote="true"` is what makes this build upload. Without it, the
extension only reads from the remote, and nothing is ever stored.

Replace `https://cache.example.com` with your server's URL, with no trailing
slash. The extension adds its own `/`, so a trailing slash puts `//` in each
request. The server refuses those requests with `400`, and nothing is cached.

## 3. Credentials (if Basic Auth is enabled on your server)

The login goes in `~/.m2/settings.xml`, or in your CI system's equivalent. If
the file does not exist, create it with the block below. If it exists, add
only the `<server>` element inside its `<servers>` element, and add
`<servers>` if it is missing.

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

The username and password are the login your server was started with:
`FSCACHE_USERNAME` and `FSCACHE_PASSWORD`, or the read-only pair
`FSCACHE_RO_USERNAME` and `FSCACHE_RO_PASSWORD`. Replace `maven` and the
password placeholder with them. The server refuses uploads from the read-only
pair with `403`, so a build that uses it sets `saveToRemote="false"`.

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
