# Security policy

## Reporting a vulnerability

Please use [GitHub's private vulnerability reporting](https://github.com/fosterstack/cache/security/advisories/new)
for this repository rather than a public issue. If that's unavailable, open
an issue asking for a private channel and we'll follow up.

## Patch targets

Security patches are never withheld from the free tier — the same fix ships
to every user, on the same day, regardless of license. Our security response
targets are the same for every user: critical and high, 14 days; medium,
30 days; low, the next regular release. A written statement counts as a
response.

**How we keep it patched.**

- **Dependencies** are kept on their latest versions.
- **Operating-system packages** in our images are updated daily to their latest versions.
- **A daily CVE audit** scans the current release with five different scanners. For each finding, an LLM decides whether it is:
  1. a real vulnerability fixed by a dependency update, which we ship as a patch release;
  2. a scanner false positive;
  3. not reachable from our product or container image;
  4. real, with a fix that exists but is not pullable by us: it sits in a dependency of one of our dependencies (sometimes compiled into it), and that dependency has to ship the fix first.

  For 2–4 we publish a VEX statement, which you can load into your own scanner.

## Known vulnerabilities

You run our images on your own systems, so you need to know they carry no known vulnerabilities when we ship them. Three independent scanners check every release: Amazon Inspector, Docker Scout and Google Artifact Analysis. Google Artifact Analysis checks only the amd64 images. A finding at any severity stops the release. There is one exception: a finding we have looked at and shown does not affect you. For each of these we publish a VEX statement, a machine-readable note that says why. Your own scanner can read it. A finding that does affect you but has no fix yet does not stop the release either, once we have published a VEX statement that says it affects you; the image then ships with that vulnerability still in it. We also build each image twice, each time on a fresh build machine. The two builds must have the same digest (the sha256 fingerprint that names one build of an image) before the image ships.

[Using our VEX with your scanner](docs/using-our-vex.md) shows how.

## FIPS 140-3

Some customers may only use cryptography approved under FIPS 140-3. For them we ship a -fips image built on Go's FIPS 140-3 validated cryptographic module. We run our whole test suite with that module set to refuse any algorithm the standard does not approve, so a stray use of unapproved cryptography fails before release. The image turns FIPS mode on by default but does not force approved-only use.

[FIPS 140-3 in our images](docs/fips.md) gives the certificate, what the validation covers, and how to check that your image is the -fips build.

## Data handling

The server may sit in a network that nothing outside should see, so you need to know what it sends and what it keeps. It sends no telemetry and never contacts FosterStack: no usage reporting, no licence check, no update ping. It makes no outbound connections at all, so it behaves the same on a host with no route to the internet. The image carries no CA certificate bundle, so the server holds no list of trusted certificate authorities and could not open a verified TLS connection to an outside server.

You can check this on a running server:

```sh
lsof -nP -a -p "$(pgrep -n fscache)" -i
```

Every socket listed should be the listener itself or a connection accepted on the listen port.

The server stores only the cache keys and blobs your build tools send it. It has no users or sessions; there is no per-user identity, only up to two optional shared Basic Auth credentials, one that can read and write and one that can only read. It keeps no request access log. When a request fails, the log line carries the HTTP method and the cache key, never the request body, a credential or a client address ([what the server logs](docs/logging.md)).

## The apk release key

The apks of a release are signed with one release key; its public half is committed at
[`build/keys/release.rsa.pub`](build/keys/release.rsa.pub).

- A retired key's public half stays published, so the apks it signed stay verifiable.
- A leak is disclosed when the key is rotated, in the security advisory for the affected releases.

## Supported versions

Only the latest minor release gets fixes.
