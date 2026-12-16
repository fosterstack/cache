# Security policy

## Reporting a vulnerability

Please use [GitHub's private vulnerability reporting](https://github.com/fosterstack/cache/security/advisories/new)
for this repository rather than a public issue. If that's unavailable, open
an issue asking for a private channel and we'll follow up.

## Supply chain security

You run an image we built, so you need to know it holds only what we meant to ship.

- **Built in CI only.** Every release is built by our release workflow, never on a person's machine. Every build job runs on a fresh GitHub-hosted runner.
- **No network during the build.** The package build and the image assembly run with the network cut off. They use only pinned inputs, and every package is checked against a hash we recorded.
- **Built twice.** We also build each image twice, each time on a fresh build machine. The two builds must have the same digest (the sha256 fingerprint that names one build of an image) before the image ships.
- **Signed and logged.** One release key, held in AWS KMS (Amazon's key storage service), signs every image, package, record and release file. Only the job that signs and publishes the release can use it. Every signature has an entry in Rekor, a public log of signatures.
- **Provenance and an SBOM.** Each release carries signed build provenance, a record of the commit and the CI run that built it, and an SBOM (the list of what is in an image) for each image. The tool that assembles the image writes the SBOM as it builds, so the list comes from the build itself, not from a scan of the finished image. [SLSA's blog](https://slsa.dev/blog/2022/05/slsa-sbom) explains why that matters.
- **A watch on the news.** Every six hours an AI agent reads security news for reports of a compromised version of any action, tool or Go module we pin. A match opens an issue for us to act on.

[Everything we do for security](docs/everything-we-do-for-security.md) lists the rest, with a link to the file that does each.

## Patches

Security patches are never withheld from the free tier — the same fix ships
to every user, on the same day, regardless of license.

**How we keep it patched.**

- **Dependencies** are kept on their latest versions.
- **Operating-system packages** in our images are updated daily to their latest versions.
- **A daily scan** checks the images of our latest release with five scanners: Grype, OSV-Scanner, Amazon Inspector, Docker Scout and Google Artifact Analysis. When a finding is real and an update fixes it, we ship the fix in a patch release. When it is real and no fix exists yet, or the image shows it does not apply, we publish a VEX statement that says so: a machine-readable note you can load into your own scanner. The statement ships in a patch release.

## Known vulnerabilities

You run our images on your own systems, so you need to know which known vulnerabilities they carry when we ship them, and why. Three independent scanners check every release: Amazon Inspector, Docker Scout and Google Artifact Analysis. Google Artifact Analysis checks only the amd64 images; the other two check amd64 and arm64. A finding at any severity stops the release. The release goes ahead only if we publish a VEX statement for each finding. Each statement says one of three things. The finding does not affect you, and the statement says why. Or the image already carries the fix, though the scanner does not see it. Or the finding affects you and no fix exists yet, and that image then ships with the vulnerability still in it.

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
