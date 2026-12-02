# Scanning FosterStack in your compliance pipeline

Before we publish a release, we scan its images by digest with two independent scanners, and we rescan the current release's images every day. This page is about what to expect when you scan our image, because a minimal image scans differently from a typical distro image.

## What to expect

A minimal image with a handful of packages can report a different operating system, or none, depending on the scanner. A scanner also finds nothing for components it holds no package record of. Scan the exact digest you pull. Each image holds three packages: `fscache`, our program as one statically linked Go binary that carries everything it runs on (the Go runtime and standard library, its TLS and cryptography included, and its Go libraries), so the image needs no C library and no OpenSSL (the `-fips` image holds `fscache-fips` in its place); `fscache-baselayout`, a few files (users and groups, `os-release`, `hosts`, `nsswitch.conf`, `protocols`, `services`) with no shell and no root certificates; and `tzdata`. The Go libraries built into the program, with their versions, are in each release's SBOM; the exact package versions and hashes are in its lock file ([verify a release](verify-release.md#4-the-sbom-and-the-inputs)).

## Package database checks

Our images have no package manager and only a few packages in the package database: the base layout, time zone data and `fscache`. That affects checks in two ways:

- A check for a forbidden package passes, as long as the package is not one of those few.
- A check for a required package passes only for the packages the image holds, and fails for anything else, such as a shell or a package manager. A check that needs a package manager to list packages may error, because the image has none.

A benchmark or policy pack written for a full operating system (Debian, Ubuntu and so on) gives confusing partial results on our image. That is a mismatch between the benchmark's assumptions and a minimal image, not a finding. Scanner content often does not check which platform a rule is for, so a scanner may score our image against a full distro benchmark. Check what each rule verifies before you read the score.

## Exit codes

A scanner's exit code, Grype's included, does not reliably tell "ran and found something above your threshold" from "could not run". Read the per-rule results from the JSON or SARIF output, and do not gate a pipeline on the exit code alone. A broken scan and a clean scan can look the same, and that gives you a green gate that checks nothing.

## No debug image

The release carries two images, production and `-fips`, and neither has a shell, so there is no debug variant to scan or to exclude from a gate. To troubleshoot a running container, use a separate helper container; see [troubleshooting without a shell](docker-deploy.md#troubleshooting-without-a-shell-in-the-image).

## Using our VEX files in your scanner

Each release carries our statements about which vulnerabilities do not affect the image, generated from one source ([`.vex/`](../.vex/)). Download them from the release page (`gh release download v${VER} --repo fosterstack/cache -p 'fosterstack-cache*'`) and check them against the signed release manifest, as [Verify our images](verify-images.md) describes. Then apply the form your scanner reads:

| Your scanner | File | How |
|---|---|---|
| Grype | `fosterstack-cache.openvex.json` | `grype IMAGE --vex fosterstack-cache.openvex.json` |
| Trivy | `fosterstack-cache.openvex.json` | `trivy image --vex fosterstack-cache.openvex.json IMAGE` |
| Docker Scout | none | No file needed: Scout reads our statements from the image itself. |
| Amazon Inspector | `fosterstack-cache-<version>.inspector-filters.json` | one suppression rule for each product scope and package a `not_affected` or `fixed` statement names: `aws inspector2 create-filter`, one rule per call |
| Google Artifact Analysis | `fosterstack-cache-<version>.csaf.json` | `gcloud artifacts vulnerabilities load-vex`, see [Google Artifact Analysis](using-our-vex.md#google-artifact-analysis) for naming your image path |

We generate the three files from the same statements. The OpenVEX file carries every statement. The CSAF file leaves out a Go standard library version the release is not built with and carries every other statement about this release's images. The Inspector file leaves out that same version and holds only suppression rules, described below. Google applies whole-image statements only. [`.vex/README.md`](../.vex/README.md) has the detail.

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

Our scan script, [`bin/check-scan.sh`](../bin/check-scan.sh), is public. It runs the two independent scanners in [our scanner list](../.github/policy/scanners.json) against the exact built images by digest. One of them also scans the four Linux archives, and the other scans the Go modules. Our policy is every severity, with the published VEX applied. A separate `govulncheck` run covers the tagged Go source with its own policy, which this page does not describe.

This Grype scan of a published image uses the same policy and VEX:

```sh
# Same severity policy and VEX as the release scan (Grype shown):
grype ghcr.io/fosterstack/cache:X.Y.Z \
  --fail-on negligible --vex fosterstack-cache.openvex.json -o json > result.json
# --fail-on does not fire on a finding of UNKNOWN severity; the scan script judges the result instead:
jq -e '(.matches | type) == "array" and (.matches | length) == 0' result.json
```

It is a simplified reproduction. Our script also runs Grype with an empty configuration file, refuses scanner configuration variables so a local setting cannot hide a finding, scans each platform of the index separately, and checks that the VEX file ignored every finding Grype reports as ignored. Grype's `--fail-on` does not fail on a finding of unknown severity, so read the findings it prints and do not rely on its exit code alone. The reproduction runs one of the two scanners, not both. Our script refuses a vulnerability database more than 48 hours old, and yours may be older or newer, so a result can differ from ours on a different day. Scanners outside our list, such as Trivy, are useful cross-checks.

To audit our VEX statements, run the scan twice against the same image and the same database snapshot, once with `--vex` and once without. Do not update the database between the runs. The difference is the set of findings that the published statements suppress.

## Proof that we ran every scanner

The release's signed scan records bind the scan results file (`scan-results.json`, one file for all scanners), by hash, to the image digests. The results file itself is not attached to the release.
