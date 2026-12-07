# Scanning FosterStack in your compliance pipeline

We scan our images at four points, with five vulnerability scanners in all, plus govulncheck for our Go code. Our VEX is the set of statements we publish that a vulnerability does not affect our image, each with the reason ([Using our VEX files](using-our-vex.md) explains it).

| Where | When | Scanners |
|---|---|---|
| Every change we push, on any branch | before it can merge into our code | Grype and OSV-Scanner on every image, OSV-Scanner and govulncheck on the Go code; a finding of any severity that our VEX does not cover stops the merge |
| Every release | before it is signed | Amazon Inspector, Docker Scout and Google Artifact Analysis on the exact images the release built (Google scans the amd64 images only); a finding of any severity that our VEX does not cover stops the release, and so does a scanner that could not scan its images |
| An image built from our latest code, not yet released | every day | Grype |
| The images of our latest release | every day | Grype and OSV-Scanner |

The five scanners use different vulnerability databases. govulncheck is the Go project's own vulnerability checker.

The daily scans stop nothing that is already released. A finding on our latest release opens a public issue in this repository. Findings on the image built from our latest code go to our daily auditor, an automated program that opens pull requests to change our VEX statements.

## What to expect

Scanners work with our image. In our own runs, Grype, Docker Scout, Amazon Inspector and Google Artifact Analysis each identify the image as Wolfi, list its three packages, and list the Go libraries built into the program. OSV-Scanner, the second scanner on every change, reads the same packages and checks them against OSV's Wolfi and Go records. Scan the exact digest you pull: the `sha256:` value that names one build of the image. [Using our VEX files](using-our-vex.md#get-the-files-for-your-release) shows the command that prints it.

Each image holds three packages: `fscache`, our program as one statically linked Go binary that carries everything it runs on (the Go runtime and standard library, its TLS and cryptography included, and its Go libraries), so the image needs no C library and no OpenSSL (the `-fips` image holds `fscache-fips` in its place); `fscache-baselayout`, a few files (users and groups, `os-release`, `hosts`, `nsswitch.conf`, `protocols`, `services`) with no shell and no root certificates; and `tzdata`, the time zone data. The Go libraries built into the program, with their versions, are in each release's SBOM (software bill of materials, the list of what is in an image); the exact versions and hashes of the packages the image was assembled from are in its lock file ([verify a release](verify-release.md#4-the-sbom-and-the-inputs)).

One difference is real. A benchmark written for a full distribution (a CIS Debian or Ubuntu pack, for example) checks for things a minimal image does not have, such as a shell or a package manager, so read what each rule checks, not the score.

## No debug image

The release carries two images, production and `-fips`, and neither has a shell, so there is no debug variant to scan or to exclude from a gate. To troubleshoot a running container, use a separate helper container; see [troubleshooting without a shell](docker-deploy.md#troubleshooting-without-a-shell-in-the-image).

## Using our VEX files in your scanner

[Using our VEX files](using-our-vex.md) has the full steps for each scanner; in short:

Each release carries our statements about which vulnerabilities do not affect the image, generated from one source ([`.vex/`](../.vex/)). Set `VER` to the release version you run, without the leading `v`. Download the files from the release page (`gh release download v${VER} --repo fosterstack/cache -p 'fosterstack-cache*'`) and check them against the signed release manifest, as [Using our VEX](using-our-vex.md) describes. Then apply the form your scanner reads. In the Grype and Trivy rows, replace `IMAGE` with the image you scan, such as `ghcr.io/fosterstack/cache@<digest>`:

| Your scanner | File | How |
|---|---|---|
| Grype | `fosterstack-cache.openvex.json` | `grype IMAGE --vex fosterstack-cache.openvex.json` |
| Trivy | `fosterstack-cache.openvex.json` | `trivy image --vex fosterstack-cache.openvex.json IMAGE` |
| Docker Scout | none | No file needed: Scout reads our statements from the image itself. |
| Amazon Inspector | `fosterstack-cache-<version>.inspector-filters.json` | one suppression rule for each product scope (one image digest, or several when the statement names the whole release image, one variant or one architecture) and package a `not_affected` or `fixed` statement names: `aws inspector2 create-filter`, one rule per call; [Using our VEX files](using-our-vex.md#amazon-inspector) has the loop that reads the file and makes each call |
| Google Artifact Analysis | `fosterstack-cache-<version>.csaf.json` | `gcloud artifacts vulnerabilities load-vex`, see [Google Artifact Analysis](using-our-vex.md#google-artifact-analysis) for naming your image path |

We generate the three files from the same statements. The OpenVEX file carries every statement. The CSAF file (the format Google reads) leaves out any Go standard library statement (package `pkg:golang/stdlib@<version>`) for a version the release is not built with, and carries every other statement about this release's images. The Inspector file leaves out that same version and holds only suppression rules, described below. Google applies only statements about a whole image, so a finding we state for one package inside the image stays reported there. [`.vex/README.md`](../.vex/README.md) has the detail.

[How our VEX statements are made](how-our-vex-is-made.md) explains how the daily auditor decides what each statement says.

## Suppression rules

A suppression rule in your scanner is only as trustworthy as the claim behind it, so every one of ours traces to a published statement. Every Inspector rule is generated from a published statement.

A `not_affected` or `fixed` statement becomes one rule for each product scope and package it names. `affected` and `under_investigation` statements never do, and neither does a statement that names no package, so those findings stay visible in your scanner. Each rule names the CVE, the digests of the release it was written for, and the package (plus the version when the statement names one), so it does not hide the same CVE in a different image.

For your own rules, put the statement ID in the rule's reason or comment, so a reviewer on your side can trace it back to our file.

## Docker Scout

Docker Scout does not apply a VEX file you give it on the command line. The `--vex-location` option is accepted, but our statements are not applied on any Scout release we tested, from 1.9.3 through 1.26.0 (Docker's open report is <!-- pinned: upstream -->
[docker/scout-cli#207](https://github.com/docker/scout-cli/issues/207)). Our
releases attach the statements to each image instead, and
[Using our VEX files](using-our-vex.md#docker-scout) gives the Scout command.

## Reproducing our scan

Our Grype scan script, [`bin/grype-scan.sh`](../bin/grype-scan.sh), is public. Our CI (the automated checks on every change we push) runs it on every change, with OSV-Scanner beside it, against the exact images it built, one image for each chip and variant. Grype also scans the four Linux archives (`fscache` and `fscache-fips`, each for amd64 and arm64), and OSV-Scanner also scans the Go modules. A finding of any severity stops the change from merging unless our VEX statements in this repository cover it. A separate `govulncheck` run checks the Go source. A govulncheck finding in code our program calls also stops the merge.

This Grype scan of a published image uses the same policy and VEX:

```sh
# Same severity policy and VEX as our CI scan:
grype ghcr.io/fosterstack/cache:X.Y.Z \
  --fail-on negligible --vex fosterstack-cache.openvex.json -o json > result.json
# --fail-on does not fire on a finding of UNKNOWN severity; the scan script judges the result instead:
jq -e '(.matches | type) == "array" and (.matches | length) == 0' result.json
```

Replace `X.Y.Z` with the version you run. To scan the exact digest, write `ghcr.io/fosterstack/cache@<digest>` in place of the tag.

It is a simplified reproduction. Our script also runs Grype with an empty configuration file, refuses scanner configuration variables so a local setting cannot hide a finding, and checks that the VEX file ignored every finding Grype reports as ignored. It scans each image of the index (the multi-platform entry a tag points to) separately. Grype's `--fail-on` does not fail on a finding of unknown severity, so read the findings it prints and do not rely on its exit code alone. Your vulnerability database may be older or newer than ours, so a result can differ from ours on a different day. Other scanners, such as Trivy, are useful cross-checks.

To audit our VEX statements, run the scan twice against the same image and the same database snapshot, once with `--vex` and once without. Do not update the database between the runs. For Grype, run `grype db update` once, then set `GRYPE_DB_AUTO_UPDATE=false` for both runs. The difference is the set of findings that the published statements suppress.

## Proof that we ran every scanner

A release is signed only after its scan has passed. The signing step waits for the scan. It does not run if Amazon Inspector, Docker Scout or Google Artifact Analysis could not scan the images it covers, or found something our VEX does not cover. Each release's run is public in [our release workflow's history](https://github.com/fosterstack/cache/actions/workflows/release.yml). Its summary lists each image, the scanners that ran on it, and the number of findings.
