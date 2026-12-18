# Post-quantum key exchange only

With `FSCACHE_TLS_POST_QUANTUM_ONLY=1`, the server accepts only TLS 1.3
connections that use a hybrid post-quantum key exchange. Every other
connection is refused. The setting is off unless you turn it on.

The setting works the same in the standard image and the `-fips` image
([FIPS 140-3](fips.md)).

The key exchange is the step at the start of a TLS connection where the client
and the server agree on the keys that encrypt it. A hybrid key exchange
combines ML-KEM, a post-quantum algorithm, with a classical elliptic-curve one,
and stays secure as long as either of the two holds. It protects against
someone who records your traffic today and decrypts it once a large quantum
computer exists.

With the setting on, the server accepts these three hybrid key exchanges and
nothing else: `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.

## Turn it on

The setting needs HTTPS, so set it next to the certificate and key
([HTTPS with Docker](docker-deploy.md#a-slightly-more-real-deployment-docker-compose)).
With Docker Compose, add it to the service's `environment` block:

```yaml
    environment:
      FSCACHE_TLS_CERT: /etc/fscache/tls/tls.crt
      FSCACHE_TLS_KEY: /etc/fscache/tls/tls.key
      FSCACHE_TLS_POST_QUANTUM_ONLY: "1"
```

With `docker run`, add `-e FSCACHE_TLS_POST_QUANTUM_ONLY=1` next to the
`-e` options for the certificate and key.

Then recreate the container so it gets the new setting: with Docker Compose,
run `docker compose up -d`; with `docker run`, remove the container and run it
again.

The only value that turns it on is `1`. Leave it empty or unset to keep it
off. The server refuses to start in two cases, with these messages:

- Any other value, such as `yes`:
  `FSCACHE_TLS_POST_QUANTUM_ONLY="yes" is not valid: set it to 1 for post-quantum key exchange only, or leave it empty`
- `1` without a certificate and key:
  `FSCACHE_TLS_POST_QUANTUM_ONLY=1 needs HTTPS: set FSCACHE_TLS_CERT and FSCACHE_TLS_KEY for post-quantum key exchange only, or leave it empty`

## With the setting off

A client that offers a hybrid key exchange already gets one. Every other
client connects as before, with TLS 1.2 or 1.3. Turning the setting on
removes TLS 1.2 and the classical key exchanges.

## Which clients can connect

A client connects when it offers one of the three hybrid key exchanges over
TLS 1.3. These do so by default:

- **Go 1.24 and later** offer `X25519MLKEM768`; Go 1.26 adds the other two
  ([Go `crypto/tls`](https://pkg.go.dev/crypto/tls#Config)).
- **Java 25.0.5 and later 25 updates, and Java 27 and later,** offer <!-- pinned: upstream -->
  `X25519MLKEM768` ([JEP 527](https://openjdk.org/jeps/527);
  [Java 25.0.5 notes](https://www.oracle.com/java/technologies/javase/25-0-5-relnotes.html)). <!-- pinned: upstream -->
  If you set the `jdk.tls.namedGroups` system property, keep
  `X25519MLKEM768` in it.
- **OpenSSL 3.5 and later** offer `X25519MLKEM768`, and so do programs that
  use OpenSSL with its default settings
  ([OpenSSL 3.5 notes](https://openssl-library.org/news/openssl-3.5-notes/)).

Gradle and Maven connect from the Java that runs them. **If that Java is 26,
25 before 25.0.5, or older, the build can't reach the cache with the setting <!-- pinned: upstream -->
on.** Run Gradle or Maven on a Java 25 update from 25.0.5 on, or on Java 27 or <!-- pinned: upstream -->
later, first, then turn the setting on.

A client that can't connect fails during the TLS handshake. The server logs
nothing for it.

## Check it

The status page (`/statusz`) has a **TLS key exchange** row that reads
`post-quantum key exchange only` when the setting is on, and `default` when it
is off. Asked by a program such as `curl` instead of a browser, `/statusz`
answers in JSON, with the same text in its `tls_key_exchange` field
([the status page](status-page.md)). With the setting on, use a `curl` built on
OpenSSL 3.5 or later; `curl -V` shows its OpenSSL version. The server's startup
log line has the same field.

To see what a connection uses, run this with OpenSSL 3.5 or later, using your
cache's host and port:

```sh
openssl s_client -connect cache.example.com:8443 -brief </dev/null 2>&1 | grep -E 'Protocol version|group'
```

With the setting on, it prints:

```text
Protocol version: TLSv1.3
Negotiated TLS1.3 group: X25519MLKEM768
```

## What it doesn't change

**The certificate.** The certificate you give the server keeps its classical
signature, such as RSA or ECDSA. The setting changes the key exchange only.

**A proxy in front of the cache.** When a load balancer, reverse proxy or
Kubernetes ingress terminates TLS in front of the cache, the client's key
exchange happens with that proxy, and this setting has no effect on it. Turn
on post-quantum key exchange in the proxy instead.
