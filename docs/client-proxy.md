# Gradle and Maven behind a company proxy

If your network sends web traffic through a proxy, decide first how your
builds should reach the cache. Both routes work; pick one.

- **Straight to the cache.** Right when the cache runs inside your network.
  Tell the build tool not to use the proxy for the cache's host name.
- **Through the proxy.** Right when the cache is outside and the proxy is the
  only way out. Give the build tool the proxy's address, and its login if it
  needs one.

Use your cache's host name as it appears in the cache URL, for example
`cache.example.com`. Several names are separated with `|`, and `*` matches
any characters, so `*.example.com|localhost` is valid.

## Gradle

Gradle takes its proxy settings from Java system properties. Put them in
`gradle.properties`, in your home folder (`~/.gradle/gradle.properties`) so
the proxy login stays out of the project:

```properties
# Through the proxy (skip these lines to go straight to the cache)
systemProp.http.proxyHost=proxy.example.com
systemProp.http.proxyPort=8080
systemProp.http.proxyUser=your-proxy-user
systemProp.http.proxyPassword=your-proxy-password
systemProp.https.proxyHost=proxy.example.com
systemProp.https.proxyPort=8080
systemProp.https.proxyUser=your-proxy-user
systemProp.https.proxyPassword=your-proxy-password

# Hosts that skip the proxy. Add the cache's host name to go straight to it.
# The name really is http: Java uses it for https too.
systemProp.http.nonProxyHosts=cache.example.com|localhost
```

The proxy settings are separate from the cache login in
[Gradle setup](gradle.md); you need both when both apply.

## Maven

Maven reads proxies from `~/.m2/settings.xml`. The build cache extension
sends its requests through Maven's own network layer, so the same entry
covers the cache:

```xml
<settings>
  <proxies>
    <proxy>
      <id>company-proxy</id>
      <active>true</active>
      <protocol>https</protocol>
      <host>proxy.example.com</host>
      <port>8080</port>
      <username>your-proxy-user</username>
      <password>your-proxy-password</password>
      <!-- Add the cache's host name to go straight to it. -->
      <nonProxyHosts>cache.example.com|localhost</nonProxyHosts>
    </proxy>
  </proxies>
</settings>
```

`<protocol>` is the one in the cache URL (`https` for `https://...`). Leave out `<username>` and `<password>` if the proxy does not ask for a login.
To go straight to the cache, keep the `<proxy>` and list the cache's host
name in `<nonProxyHosts>`, as above. The cache login is a separate `<server>`
entry, described in [Maven setup](maven.md).

## Check it

Run `curl -s -o /dev/null -w '%{http_code}\n' -x http://proxy.example.com:8080 https://cache.example.com/healthz`
from the build machine, adding `-U your-proxy-user:your-proxy-password` if the
proxy asks for a login. For the straight route, use `--noproxy cache.example.com`
instead of `-x`. `200` means that route reaches the cache.

## Locked-down networks

The install steps in [install.md](install.md) look up the latest version at
`api.github.com`. If your network blocks it, allow that host or set the
version yourself and skip the lookup.
