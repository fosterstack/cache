# Security policy

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven. It ships as a single program or a small container image; the [README](README.md) has the details.

## Reporting a vulnerability

Please use [GitHub's private vulnerability reporting](https://github.com/fosterstack/cache/security/advisories/new)
for this repository rather than a public issue. If you cannot use it, open
an issue asking for a private channel, and put no details of the vulnerability
in that issue. We'll follow up.

## Patch targets

Security patches are never withheld from the free tier — the same fix ships
to every user, on the same day, regardless of license. Our security response
targets are the same for every user: critical and high, 14 days; medium,
30 days; low, the next regular release. A written statement counts as a
response.

**How we keep it patched.**

- **Dependencies** are kept on their latest versions.
- **Operating-system packages** in our images are updated daily to their latest versions.
- **A daily scan** checks the images of our latest release with five scanners: Grype, OSV-Scanner, Amazon Inspector, Docker Scout and Google Artifact Analysis. When a finding is real and an update fixes it, we ship the fix in a patch release. When it is real and no fix exists yet, or the image shows it does not apply, we publish a VEX statement that says so. A VEX (Vulnerability Exploitability eXchange) statement is a machine-readable note about one vulnerability that you can load into your own scanner. The statement ships in a patch release.

## Known vulnerabilities

You run our images on your own systems, so you need to know which known vulnerabilities they carry when we ship them, and why.

Three independent scanners check every release before it ships: Amazon Inspector, Docker Scout and Google Artifact Analysis. These are three of the five scanners in the daily scan above. Google Artifact Analysis checks only the amd64 images. The other two check both the amd64 and the arm64 images.

A finding at any severity stops the release. The release goes ahead only if we publish a VEX statement for each finding. Each statement says one of three things:

- The finding does not affect you, and the statement says why.
- The image already carries the fix, though the scanner does not see it.
- The finding affects you and no fix exists yet.

The third kind is how an image can ship with a known vulnerability still in it. Our VEX file names each such finding, so you can see which ones they are. [Using our VEX with your scanner](docs/using-our-vex.md) shows how to download the file and load it into your scanner.

We also build each image twice, each time on a fresh build machine. The two builds must have the same digest (the sha256 fingerprint that names one build of an image) before the image ships.

## FIPS 140-3

Some customers may only use cryptography approved under FIPS 140-3. For them we ship a -fips image built on Go's FIPS 140-3 validated cryptographic module. We run our whole test suite with that module set to refuse any algorithm the standard does not approve, so a stray use of unapproved cryptography fails before release. The image turns FIPS mode on by default but does not force approved-only use.

[FIPS 140-3 in our images](docs/fips.md) gives the certificate, what the validation covers, and how to check that your image is the -fips build.

## Data handling

The server may sit in a network that nothing outside should see, so you need to know what it sends and what it keeps. It sends no telemetry and never contacts FosterStack: no usage reporting, no license check, no update ping. It makes no outbound connections at all, so it behaves the same on a host with no route to the internet. The image carries no CA certificate bundle. That bundle is the list of certificate authorities a program trusts. Without it, the server could not open a verified TLS connection to an outside server.

You can check this on a running server. The image has no shell, so run the check on the host that runs the server, as root. You need `lsof` and `nsenter` (part of util-linux) on that host. `nsenter` runs `lsof` inside the server's network namespace, so it sees the server's sockets whether the server runs in a container or not:

```sh
PID=$(pgrep -n fscache)
sudo nsenter -t "$PID" -n lsof -nP -a -p "$PID" -i
```

The first line `lsof` prints is its column header, not a socket. On a pass, every line under it ends in `:8080 (LISTEN)`, the server's listening port, or shows a connection whose first address ends in `:8080`, such as `172.17.0.2:8080->172.17.0.1:51234 (ESTABLISHED)`. Each such connection is one that a client, such as a build tool, opened to the server. 8080 is the default port; if you changed it, look for yours. Any other line is a connection the server opened itself: [report it to us](#reporting-a-vulnerability) as a vulnerability.

The server stores only the cache keys and the cached files (blobs) your build tools send it. It has no users or sessions; there is no per-user identity, only up to two optional shared Basic Auth credentials, one that can read and write and one that can only read. It keeps no request access log. When the server fails to read or store a cache entry, or a download to a build tool is cut off, it logs one line. That line names the HTTP method and the cache key. It never holds the request body, a credential or a client address. [What the server logs](docs/logging.md) has the details.

## The apk release key

An apk is a package file. Our container images are built from the apks of each release. The apks of a release are signed with one release key. With the key's public half, you can check that an apk was signed by us. Each release's page under [Releases](https://github.com/fosterstack/cache/releases) carries its apks, named like `amd64-fscache-X.Y.Z.apk`. The public half is in this repository at
[`build/keys/release.rsa.pub`](build/keys/release.rsa.pub).

- A retired key's public half stays published, so the apks it signed stay verifiable.
- A leak is disclosed when the key is rotated, in the security advisory for the affected releases.

## Supported versions

Only the latest minor release gets fixes. A version has three numbers: major, minor and patch. Fixes ship as patch releases of the newest minor release. Older minor releases get none.
