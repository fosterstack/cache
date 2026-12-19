# Controls: how our build and images are made and checked

DRAFT. Not signed. It says how our build chain
meets each control below, what evidence the chain leaves and the command that checks it. It makes no promise beyond those
facts, and no claim that FosterStack Cache is compliant with, or certified against, any framework: a control here means the
practice is designed to serve it.

None of the commands below has been run against a published release yet. Each one says so. The published release files are the evidence; this page names the file that carries each one.

The version changes only when the build chain changes, never for a
patch release. Earlier versions and the differences between
them are in this repository's history.

## Version history

| Version | Signed | Change |
|---|---|---|
| 1 | not yet signed | The first version. |

## How a release is built

A release is built only by the workflow [release.yml](../.github/workflows/release.yml). It starts in one of two ways.
Either we push a signed version tag, or we start a [patch release](patch-releases.md). Each job runs on a fresh
GitHub-hosted runner and asks only for the permissions it needs.

| Stage | Jobs | What it does |
|---|---|---|
| Verify | `verify` | Checks the version tag, or a patch release's branch, and the commit it names. Checks that CI passed on that commit. Checks the candidate images in our private registry: the images CI built from that commit, which we tested. The build jobs and the `sign and publish` job of [publish.yml](../.github/workflows/publish.yml#L20) use that one commit. |
| Build | `build-arm64`, `build-amd64` | Builds our software packages on a runner of each chip, amd64 and arm64. The amd64 job then builds the production and `-fips` images and the program's download archives. It lists the digest (SHA-256 checksum) of everything it made. It also runs govulncheck (the Go project's vulnerability checker) on our Go code. Neither job holds a stored secret or can reach the release key. |
| Compare | `compare` | Checks that the images Build made are the candidate images, bit for bit. Then Amazon Inspector, Docker Scout and Google Artifact Analysis scan them. This job signs in to those scanners but cannot reach the release key, the key that signs our releases. |
| Sign and publish | `sign and publish` ([publish.yml](../.github/workflows/publish.yml#L20)) | The only job that can reach the release key. It first checks Build's records (what each build step read and made) against the files Build made, and signs the records. It then signs the provenance (the record of the commit and the run that built the release) and each release file. It checks all of that before it publishes. It publishes the images under the digests we tested. |
| Merge | `back-merge` ([publish.yml](../.github/workflows/publish.yml#L220)) | The release's pull request merges into our main branch, and that merge starts publish.yml. After `sign and publish`, this job merges main back into our other branches. It cannot reach the release key. |

Before a minor or major release, the candidate images run our Gradle, Maven and Kubernetes tests, and a test that the
server makes no outbound connection ([promote.yml](../.github/workflows/promote.yml)). A patch release gets
the tests CI runs on every change. The Compare job is what ties the tested images to the release.

## The controls

Control numbers are from NIST SP 800-53 Rev. 5. In every command, `<IMAGE_REF>`, `<IMAGE_REF_FIPS>` and `<TAG>` are the
ones defined in [verify-release.md](verify-release.md), which also tells you how to get `release.rsa.pub`.

| Control | How the build and images meet it | Evidence: the release file or repository file that shows it | Command you run |
|---|---|---|---|
| CM-7 Least functionality | Each image holds only our own base-layout package, time zone data and the `fscache` program: no shell, no package manager, no base image ([apko.yaml](../build/apko.yaml)). | One SBOM per image and chip, `production-amd64.sbom.json`, `production-arm64.sbom.json`, `fips-amd64.sbom.json` and `fips-arm64.sbom.json`, each with its `.bundle`, on every release. | `cosign verify-blob --key release.rsa.pub --bundle production-amd64.sbom.json.bundle production-amd64.sbom.json`, then `jq -r '.packages[] \| select(any(.externalRefs[]?; .referenceLocator \| startswith("pkg:apk/"))) \| .name' production-amd64.sbom.json \| sort -u` lists every package installed in the image. Use the other three files the same way. Not run against a real release. |
| SC-7 Boundary protection | The program makes no outbound connection and the images carry no certificate bundle, so no call to a public server can succeed. A test of each release starts the candidate with outbound traffic denied; a source check refuses outbound code ([check-no-outbound.py](../bin/check-no-outbound.py)). | The package lists in the SBOMs above. | The `jq` command of the CM-7 row. |
| SC-12 Cryptographic key management | One long-lived key signs every release file except the key manifest: the release key, held in a cloud key service and never in a build job. Only the `sign and publish` job ([publish.yml](../.github/workflows/publish.yml#L20)) can reach it. Each signature has an entry in Rekor, a public log of signatures. A separate root key, kept offline, signs the manifest that names the release key and its validity. | `release-key-manifest.json` and `release-key-manifest.sig` on every release (the repository holds the first ones in `.github/policy/`, with the root key's public half, `release-key-root.pub`). | The commands of [Check the release key](verify-key.md). Not run against a real release. |
| SC-13 Cryptographic protection | The `-fips` image uses Go's FIPS 140-3 module with FIPS mode on by default, as [fips.md](fips.md) states, including what the validation does and does not cover. The release pipeline's own signing tools are not claimed to be FIPS-validated. The test suite also runs in `fips140=only` mode on every push to every branch ([ci.yml](../.github/workflows/ci.yml)). CI starts both images it builds, including every release's candidate images, and fails unless the `-fips` image reports FIPS mode on and the production image reports it off ([check-fips.sh](../bin/check-fips.sh)). | The startup log and `/statusz` of the image you run. | Run the `-fips` image as [docker-deploy.md](docker-deploy.md) runs the production image, with `<IMAGE_REF_FIPS>` as the image, then `curl -fsS localhost:8080/statusz`: it shows `"fips140":true` and the module note described in [fips.md](fips.md). Not run against a real release. |
| SC-17 Public key infrastructure certificates | The images hold no public root certificates; the server uses only a certificate and key the operator supplies (`FSCACHE_TLS_CERT` and `FSCACHE_TLS_KEY`, see [docker-deploy.md](docker-deploy.md)). Our release signing uses a key, not a certificate, so there is no certificate authority of ours to trust. | The package lists in the SBOMs. | After the CM-7 `cosign verify-blob` check, the CM-7 `jq` command lists no package whose name contains `ca-certificates`. Not run against a real release. |
| SR-4 Provenance | Each release carries signed build provenance that names the commit and the run that made the images and archives, and the digest of each image. | `provenance.bundle.json` on every release. | `cosign verify-blob-attestation --key release.rsa.pub --bundle provenance.bundle.json --type https://slsa.dev/provenance/v1 --check-claims=false`, and the digest check in step 4 of [verify-release.md](verify-release.md#4-digests). Not run against a real release. |
| SR-11 Component authenticity | Packages come only from our own archive, named by a committed digest, and each is checked against its recorded hash and its signing key before an image is assembled; the build tools are checked against pinned checksums. The images are signed by digest in both registries. | `production.full.lock.json` and `fips.full.lock.json` (the packages each image was assembled from), `dependency-list.json`, each with its `.bundle`, and the image signatures, on every release. | `cosign verify-blob --key release.rsa.pub --bundle production.full.lock.json.bundle production.full.lock.json`, and `cosign verify --key release.rsa.pub <IMAGE_REF>`. Not run against a real release. |

## What this document does not cover

- Hardware separation of builds is not something GitHub-hosted runners let us show.
