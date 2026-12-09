# Controls: how our build and images are made and checked

DRAFT. Not signed.

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven, shipped as container images and download archives ([README](../README.md)). This page is for your security reviewer or auditor. It maps our build to security controls of NIST SP 800-53, the US government's catalog of security practices. For each control it gives what we do, the file that shows it, and a command you can run.

The page makes no promise beyond those facts. It makes no claim that FosterStack Cache is compliant with, or certified against, any framework. A control listed here means our practice is designed to serve it.

This page has a version number, in the table below. It changes only when the way we build and sign a release changes, never for a patch release.

## Version history

| Version | Signed | Change |
|---|---|---|
| 1 | not yet signed | The first version. |

## How a release is built

A release is built only by our release workflow, [release.yml](../.github/workflows/release.yml), which runs on GitHub. It starts in one of two ways:

- We push a signed version tag, such as the tag of a new minor version.
- We start a [patch release](patch-releases.md), a release that only fixes bugs or vulnerabilities. The workflow then makes that release's version tag and signs it.

Each job of the workflow runs on a fresh GitHub-hosted machine (a runner). Each job asks only for the permissions it needs. The jobs run in this order:

| Stage | Jobs | What it does |
|---|---|---|
| Verify | `verify` | Checks the version tag, or a patch release's branch, and the commit it names. Checks that our automated tests (CI) passed on that commit. CI already built images from that commit and we tested them. Verify checks that those images, the candidate images, are in our private registry. The later jobs all use that one commit. |
| Build | `build-arm64`, `build-amd64` | Builds our software packages, once on an amd64 machine and once on an arm64 machine. The amd64 job then builds the two images and the download archives of the `fscache` program. The two images are production and `-fips`, the build with FIPS 140-3 validated cryptography ([fips.md](fips.md)). The job lists the digest (SHA-256 checksum) of everything it made. It also runs govulncheck, the Go project's vulnerability checker, on our Go code. Neither job holds a stored secret or can reach the release key. |
| Compare | `compare` | Checks that the images the Build jobs made are the candidate images, bit for bit. Then three vulnerability scanners scan them: Amazon Inspector, Docker Scout and Google Artifact Analysis. This job signs in to those scanners. It cannot reach the release key, the key that signs our releases. |
| Sign and publish | `sign-and-publish` | The only job that can reach the release key. Each build job keeps a record of what it read and made. This job checks those records against the files the build jobs made, and signs the records. It then signs the provenance, the record of the commit and the run that built the release. It also signs each release file, and a patch release's tag. It checks all of that, then publishes. It publishes the images under the digests we tested. It attaches the signed files to the release's page on GitHub, under [Releases](https://github.com/fosterstack/cache/releases). |
| Merge | `merge` | Merges the released commit into our main branch. It cannot reach the release key. |

Before a minor or major release, the production image runs our tests on an amd64 machine ([promote.yml](../.github/workflows/promote.yml)). They run the cache with Gradle, with Maven and on Kubernetes. One more test shows that the server makes no outbound connection. A patch release gets the tests CI runs on every change. The Compare job is what ties the tested images to the release.

## The controls

Control numbers are from NIST SP 800-53 Rev. 5. The commands are below the table.

| Control | How the build and images meet it | Evidence: the release file or repository file that shows it | Command |
|---|---|---|---|
| CM-7 Least functionality | Each image holds only three packages: our own base-layout package (a few system files, such as the user list), time zone data and the `fscache` program. It has no shell and no package manager. It is not built on top of another image ([apko.yaml](../build/apko.yaml)). | `production.sbom.json` and `fips.sbom.json` on every release. An SBOM (software bill of materials) lists what is in an image. Each comes with a `.bundle` file that holds its signature. | [CM-7](#cm-7) |
| SC-7 Boundary protection | The program makes no outbound connection. The images carry no certificate bundle, the list of public certificates a program needs to trust an outside server, so no call to a public server can succeed. Before each minor or major release, a test starts the amd64 production image with outbound traffic denied and records any attempt ([acceptance-egress.sh](../bin/acceptance-egress.sh)). A check of our source code refuses code that makes outbound connections ([check-no-outbound.py](../bin/check-no-outbound.py)). | The package list in the SBOM above. | [CM-7](#cm-7). No command checks the egress test's result. |
| SC-12 Cryptographic key management | One long-lived key, the release key, signs every release file except the key manifest. It is held in AWS KMS, Amazon's key service, and never in a build job. Only the `sign-and-publish` job ([release.yml](../.github/workflows/release.yml)) can reach it. Each signature has an entry in Rekor, a public log of signatures. A separate root key, kept offline, signs the key manifest. The key manifest names the release key and the times it is valid. | `release-key-manifest.json` and `release-key-manifest.sig` on every release. Use the copies on the release's page. The repository's `.github/policy/` folder holds the root key's public half, `release-key-root.pub`. | The commands of [Check the release key](verify-key.md). |
| SC-13 Cryptographic protection | The `-fips` image uses Go's FIPS 140-3 module with FIPS mode on by default, as [fips.md](fips.md) states, including what the validation does and does not cover. The release pipeline's own signing tools are not claimed to be FIPS-validated. The test suite also runs in `fips140=only` mode on every push to every branch ([ci.yml](../.github/workflows/ci.yml)). In that mode, any cryptography outside the module fails. CI starts the amd64 images it builds, including every release's candidate images. It fails unless the `-fips` image reports FIPS mode on and the production image reports it off ([check-fips.sh](../bin/check-fips.sh)). | The startup log and the `/statusz` status page of the `-fips` image you run. | [SC-13](#sc-13) |
| SC-17 Public key infrastructure certificates | The images hold no public root certificates. The server uses only the certificate and key you supply (`FSCACHE_TLS_CERT` and `FSCACHE_TLS_KEY`, see [docker-deploy.md](docker-deploy.md)). Our release signing uses a key, not a certificate. So there is no certificate authority of ours that you would need to trust. | The package list in the SBOM. | [SC-17](#sc-17) |
| SR-4 Provenance | Each release carries signed build provenance. It names the commit and the run that made the images and archives, and the digest of each image. | `provenance.bundle.json` on every release. | Steps 3 and 4 of [Verify a release](verify-release.md#3-provenance). |
| SR-11 Component authenticity | Packages come only from our own package archive, named by a digest we commit to the repository. Before an image is assembled, each package is checked against its recorded hash and its signing key. The build tools are checked against checksums we record in advance. The images are signed by digest in both registries we publish to, `ghcr.io/fosterstack/cache` and Docker Hub's `docker.io/fosterstack/cache`. | `production.full.lock.json` and `fips.full.lock.json` (lock files: the packages each image was assembled from), `dependency-list.json`, each with its `.bundle`, and the image signatures, on every release. | [SR-11](#sr-11) |

## Commands

You need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and [jq](https://jqlang.org/download/). Download the files each command names from the release's page under [Releases](https://github.com/fosterstack/cache/releases). Get `release.rsa.pub` from [Check the release key](verify-key.md). Replace `<IMAGE_REF>` and `<IMAGE_REF_FIPS>`, angle brackets included, as [Verify a release](verify-release.md) says. If a command fails, do not run the image.

### CM-7

The first command prints `Verified OK`. The second lists every package in the production image.

```sh
cosign verify-blob --key release.rsa.pub --bundle production.sbom.json.bundle production.sbom.json
jq -r '.packages[].name' production.sbom.json
```

### SC-13

Start the `-fips` image on this machine, then read its status page:

```sh
docker run -d --name fscache-fips -p 127.0.0.1:8080:8080 <IMAGE_REF_FIPS>
curl -fsS --retry 5 --retry-connrefused localhost:8080/statusz
```

It shows `"fips140":true` and the module note described in [fips.md](fips.md). If you turned on TLS ([docker-deploy.md](docker-deploy.md)), use `https://` and add `--cacert` with the certificate of the authority that signed yours. If you turned on Basic Auth, add `-u` and your user name.

### SC-17

After the CM-7 `cosign verify-blob` check, this prints `true` when the image has no `ca-certificates` package:

```sh
jq -e '[.packages[].name | select(test("ca-certificates"))] | length == 0' production.sbom.json
```

### SR-11

The first command prints `Verified OK`. The second lists the checks cosign made on the image signature.

```sh
cosign verify-blob --key release.rsa.pub --bundle production.full.lock.json.bundle production.full.lock.json
cosign verify --key release.rsa.pub <IMAGE_REF>
```

## What this document does not cover

- Hardware separation of builds. GitHub-hosted runners do not let us show that each build ran on its own hardware.
