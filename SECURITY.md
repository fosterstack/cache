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
- **A daily scan** checks the images of our latest release with five different scanners: Grype, OSV-Scanner, Amazon Inspector, Docker Scout and Google Artifact Analysis. It is separate from the scan of each release before it ships, described under Known vulnerabilities below. AI models review each finding and rule whether it is a real vulnerability in our image or a false alarm. We then make the change that ruling calls for, in a pull request that merges only after reviewers approve it and our automated checks pass. A finding ends in one of four ways:
  1. It is real, and updating a dependency fixes it. We ship the fix in a patch release.
  2. It does not affect our image: the vulnerable component is not in the image, or our product never runs the vulnerable code. We publish a VEX statement that says so and gives the evidence. A VEX statement is a machine-readable note about one known vulnerability, and it ships with our next release.
  3. It is real, and we cannot take the fix yet, because one of our dependencies has to ship it first. We publish a VEX statement that says the image is affected, that no fix is available to us yet, and what we are doing about it.
  4. The models judge it a false alarm, but cannot show evidence for that from the image. We record the ruling and publish no VEX statement, because we never say an image is not affected without evidence.

  You can load our VEX statements into your own scanner.

## Known vulnerabilities

You run our images on your own systems, so you need to know which known vulnerabilities they carry when we ship them, and why. Three independent scanners check every release: Amazon Inspector, Docker Scout and Google Artifact Analysis. Google Artifact Analysis checks only the amd64 images. Amazon Inspector and Docker Scout check the images for both chips, amd64 and arm64. A finding at any severity stops the release. The release goes ahead only if we publish a VEX statement for each finding: a machine-readable note that your own scanner can read. Each statement says one of three things. The finding does not affect you, and the statement says why. Or the image already carries the fix, though the scanner does not see it. Or the finding affects you and no fix exists yet, and that image then ships with the vulnerability still in it. We also build each image twice, each time on a fresh build machine. The two builds must have the same digest (the sha256 fingerprint that names one build of an image) before the image ships.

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
