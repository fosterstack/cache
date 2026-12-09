# Gradle and Maven behind a company proxy

The cache on this page is the FosterStack Cache server your team runs. Its URL
is the one in your [Gradle setup](gradle.md) or [Maven setup](maven.md).
`cache.example.com`, `proxy.example.com`, port `8080`, `your-proxy-user` and
`your-proxy-password` are placeholders: put in your own values.

If your network sends web traffic through a proxy, decide first how your
builds should reach the cache. Both routes work; pick one.

- **Straight to the cache.** The right choice when the cache runs inside your network.
  Tell the build tool not to use the proxy for the cache's host name.
- **Through the proxy.** The right choice when the cache is outside and the proxy is the
  only way out. Give the build tool the proxy's address, and its login if it
  needs one.

Use your cache's host name as it appears in the cache URL, for example
`cache.example.com`. The `nonProxyHosts` lists below separate several names
with `|`. A `*` matches any characters, so `*.example.com|localhost` is valid.

## Gradle

Gradle takes its proxy settings from Java system properties. Put them in
`gradle.properties`, in your home folder (`~/.gradle/gradle.properties`) so
the proxy login stays out of the project.

### Straight to the cache

Add the cache's host name to the hosts that skip the proxy. Java has one
setting for this. Its name says http, and Java uses it for https too:

```properties
systemProp.http.nonProxyHosts=cache.example.com|localhost
```

If the file already has this line, add the cache's host name to it, after a `|`.

### Through the proxy

Give Java the proxy for both http and https. Leave out the user and password
lines if the proxy does not ask for a login:

```properties
systemProp.http.proxyHost=proxy.example.com
systemProp.http.proxyPort=8080
systemProp.http.proxyUser=your-proxy-user
systemProp.http.proxyPassword=your-proxy-password
systemProp.https.proxyHost=proxy.example.com
systemProp.https.proxyPort=8080
systemProp.https.proxyUser=your-proxy-user
systemProp.https.proxyPassword=your-proxy-password
```

Keep the cache's host name out of `systemProp.http.nonProxyHosts`. A host in
that list skips the proxy.

The proxy settings are separate from the cache login in
[Gradle setup](gradle.md); you need both when both apply.

## Maven

Maven reads proxies from `~/.m2/settings.xml`. The build cache extension
sends its requests through Maven's own network layer, so the same entry
covers the cache. If the file already has a `<proxies>` section, add the
`<proxy>` inside it rather than a second `<proxies>`.

### Through the proxy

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
    </proxy>
  </proxies>
</settings>
```

Set `<protocol>` to the start of your cache URL: `https` for `https://...`,
`http` for `http://...`. Leave out `<username>` and `<password>` if the proxy
does not ask for a login. Keep the cache's host name out of this entry's
`<nonProxyHosts>`.

### Straight to the cache

If your `settings.xml` has no `<proxy>` entry, you need nothing here: Maven
already goes straight to the cache. Otherwise keep the `<proxy>` entry and add
the cache's host name to its `<nonProxyHosts>`:

```xml
      <nonProxyHosts>cache.example.com|localhost</nonProxyHosts>
```

The cache login is a separate `<server>` entry, described in
[Maven setup](maven.md).

## Check it

`/healthz` is the cache's health address. It answers `200` when the cache is
up, and it needs no cache login. Run the command for your route from the build
machine:

```sh
# Through the proxy. Add -U your-proxy-user:your-proxy-password if the proxy asks for a login.
curl -s -o /dev/null -w '%{http_connect} %{http_code}\n' -x http://proxy.example.com:8080 https://cache.example.com/healthz

# Straight to the cache:
curl -s -o /dev/null -w '%{http_code}\n' --noproxy cache.example.com https://cache.example.com/healthz
```

The through-proxy command prints two numbers: the proxy's answer first, then
the cache's. The other command prints only the cache's.

`200` from the cache means that route reaches the cache. `407` from the proxy
means the proxy wants a login: add `-U`, or check the user and password. `000`
from the cache, with no `407` before it, means no answer came back: check the
host names and the port.

## Locked-down networks

The install steps in [install.md](install.md) look up the latest version at
`api.github.com`. If your network blocks it, allow that host, or skip the
lookup and set the version yourself. Find the newest version on the
[releases page](https://github.com/fosterstack/cache/releases) and set it
without the `v`, for example `VERSION=X.Y.Z`.
