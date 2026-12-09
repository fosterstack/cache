# Scanning FosterStack in your compliance pipeline

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven, shipped as container images ([README](../README.md)). This page is for you if you scan our images in your own pipeline. It says which scanners we run, what your scanner should find, and how to give it our VEX statements.

We scan our images at three points, with five vulnerability scanners in all. We also check our Go code with govulncheck, the Go project's own vulnerability checker, on every change we push to any branch, main included. It does not read our VEX statements. A finding in code our program calls stops the merge. Our VEX (Vulnerability Exploitability eXchange) statements say, for one vulnerability at a time, whether it affects our image and why. [Using our VEX files](using-our-vex.md) explains them.

| Where | When | Scanners |
|---|---|---|
| Every change we push, on any branch except main (a change reaches main only after its images were built and scanned on the branch it came from) | before it can merge into our code | Grype and OSV-Scanner scan every image. OSV-Scanner also scans the Go libraries our code uses. A finding of any severity stops the merge, unless one of our VEX statements covers it. |
| Every release | before it is signed | Amazon Inspector, Docker Scout and Google Artifact Analysis scan the exact images the release built. Google Artifact Analysis scans only the amd64 images, in this scan and in the daily scan below. A finding of any severity stops the release, unless one of our VEX statements covers it. A scanner that could not scan its images also stops the release. |
| The images of our latest release | every day | All five scanners: Grype, OSV-Scanner, Amazon Inspector, Docker Scout and Google Artifact Analysis |

The five scanners use different vulnerability databases, so they can report different findings for the same image.

The daily scan does not stop anything that is already released. We check each finding it reports against our code. The fix, or a VEX statement that says why our image is not affected, ships in a patch release.

## What to expect

Common scanners can read our image. In our own runs, Grype, Docker Scout, Amazon Inspector and Google Artifact Analysis each recognize the image as Wolfi (a Linux distribution made for containers), find its three packages, and find the Go libraries built into our program. OSV-Scanner, which runs beside Grype on every change, reads the same packages and checks them against OSV's records for Wolfi and Go.

Scan the exact image you pull, named by its digest: the `sha256:` value that names one build of the image. [Using our VEX files](using-our-vex.md#get-the-files-for-your-release) shows the command that prints it.

Each image holds three packages:

- `fscache`: our program, one statically linked Go binary. It carries everything it runs on: the Go runtime, the Go standard library (TLS and cryptography included) and its Go libraries. So the image needs no C library and no OpenSSL. In the `-fips` image, this package is `fscache-fips`.
- `fscache-baselayout`: a few system files (users and groups, `os-release`, `hosts`, `nsswitch.conf`, `protocols`, `services`). It has no shell and no root certificates.
- `tzdata`: time zone data.

Two files attached to each release name the Go libraries built into the program, with their versions: `fscache-modules.spdx.json` for the production image and `fscache-modules-fips.spdx.json` for the `-fips` image. Each release also has an SBOM (software bill of materials: the list of what is in an image) for each image. The image's lock file gives the exact versions and hashes of the packages the image was built from. See [verify a release](verify-release.md#5-the-sbom-and-the-inputs) for the SBOM and the lock file.

If you also run a compliance benchmark on our image, read what each rule checks, rather than the overall score. A benchmark written for a full Linux distribution, such as a CIS benchmark for Debian or Ubuntu, checks for things a minimal image does not have, such as a shell or a package manager. Our image fails those rules because it leaves those things out.

## No debug image

The release carries two images, production and `-fips`, and neither has a shell. There is no debug image for you to scan, or to leave out of your checks. To troubleshoot a running container, use a separate helper container; see [troubleshooting without a shell](docker-deploy.md#troubleshooting-without-a-shell-in-the-image).

## Using our VEX files in your scanner

[Using our VEX files](using-our-vex.md) has the full steps for each scanner. You need the [GitHub CLI](https://cli.github.com/) (`gh`), signed in with `gh auth login`, and the scanner you use. In short:

1. Set `VER` to the release version you run, without the leading `v`: for example, `VER=X.Y.Z` with your version in place of `X.Y.Z`.
2. Download the release's VEX files: `gh release download v${VER} --repo fosterstack/cache -p 'fosterstack-cache*'`.
3. Check them against the signed release manifest. Follow [Get the files for your release](using-our-vex.md#get-the-files-for-your-release) from its start: its steps also set up what the check needs.
4. Give your scanner the file it reads, from the table below. In the Grype and Trivy rows, replace `IMAGE` with the image you scan, such as `ghcr.io/fosterstack/cache@<digest>`.

| Your scanner | File | How |
|---|---|---|
| [Grype](https://github.com/anchore/grype#installation) | `fosterstack-cache.openvex.json` | `grype IMAGE --vex fosterstack-cache.openvex.json` |
| [Trivy](https://trivy.dev/) | `fosterstack-cache.openvex.json` | `trivy image --vex fosterstack-cache.openvex.json IMAGE` |
| Docker Scout | none | No file needed: Scout reads our statements from the image itself. |
| Amazon Inspector | `fosterstack-cache-v${VER}.inspector-filters.json` | Load each suppression rule in the file into your account. [Amazon Inspector](using-our-vex.md#amazon-inspector) has the commands. |
| Google Artifact Analysis | `fosterstack-cache-v${VER}.csaf.json` | Load the file for your copy of our image. [Google Artifact Analysis](using-our-vex.md#google-artifact-analysis) has the commands. |

We generate all three files from one set of statements, kept in [`.vex/`](../.vex/):

- The OpenVEX file holds every statement.
- The CSAF file (the format Google reads) leaves out any statement about a version of the Go standard library (package `pkg:golang/stdlib@<version>`) that this release is not built with. It holds every other statement about this release's images.
- The Inspector file leaves out those same statements, and holds only suppression rules, described below.

Google applies a statement only when it is about a whole image. If our statement is about one package inside the image, Google still reports that finding. [`.vex/README.md`](../.vex/README.md) has the detail.

[How our VEX statements are made](how-our-vex-is-made.md) explains how we decide what each statement says.

## Suppression rules

A suppression rule hides a finding in your scanner. It is only as trustworthy as the claim behind it, so we generate every Inspector rule from one of our published statements.

Only a statement that says `not_affected` or `fixed`, and names a package, becomes rules. A statement that says `affected` or `under_investigation` never does, so those findings stay visible in your scanner.

A statement becomes one rule for each package it names and each set of images it covers. A set of images is one of these:

- one image digest;
- the digests of the whole release;
- the digests of one variant (production or `-fips`);
- the digests of one chip.

Each rule names the CVE, the image digests of the release it was written for, and the package. It names the package's version too, when the statement gives one. So a rule does not hide the same CVE in a different image.

If you write a suppression rule by hand, put the CVE from the statement's `vulnerability` field in the rule's reason or comment, so a reviewer on your side can trace it back to our file.

## Docker Scout

Docker Scout does not apply a VEX file you give it on the command line. It accepts the `--vex-location` option, but on every Scout release we tested, from 1.9.3 through 1.26.0, it does not apply our statements (Docker's open report is <!-- pinned: upstream -->
[docker/scout-cli#207](https://github.com/docker/scout-cli/issues/207)). Instead, our
releases attach the statements to each image, and
[Using our VEX files](using-our-vex.md#docker-scout) gives the Scout command.

## Reproducing our scan

Our Grype scan script, [`bin/grype-scan.sh`](../bin/grype-scan.sh), is public. Our CI (the automated checks that run on every change we push) runs it on every change to any branch except main, against the exact images it built: one for each chip and each variant. Main is left out because a change reaches main only after its images were built and scanned on the branch it came from. OSV-Scanner runs beside Grype. Grype also scans the four Linux archives (`fscache` and `fscache-fips`, each for amd64 and arm64). OSV-Scanner also scans the Go modules (the Go libraries our code uses). A finding of any severity stops the change from merging, unless our VEX statements in this repository cover it. A separate govulncheck run checks our Go source code. A finding in code our program calls also stops the merge.

This Grype scan of a published image applies our VEX file and fails on any finding, of any severity, that the file does not hide. Before you run it, replace `vX.Y.Z` with the version you run, and run it in the folder that holds `fosterstack-cache.openvex.json` (step 2 above). You also need [jq](https://jqlang.org/download/).

```sh
# Apply our VEX file; fail on a finding of any severity:
grype ghcr.io/fosterstack/cache:vX.Y.Z \
  --fail-on negligible --vex fosterstack-cache.openvex.json -o json > result.json
# --fail-on does not fire on a finding of UNKNOWN severity, so this check fails on any finding left:
jq -e '(.matches | type) == "array" and (.matches | length) == 0' result.json
```

On a pass, the `jq` command prints `true`. On a fail, it prints `false` and exits with a non-zero status; `result.json` then lists each finding left. To scan the exact digest, write `ghcr.io/fosterstack/cache@<digest>` in place of the tag.

This is a simpler version of our script. Our script also:

- runs Grype with an empty configuration file;
- refuses to run when a Grype setting is in its environment, so a local setting cannot hide a finding;
- checks that every finding Grype reports as ignored was ignored because of our VEX file;
- scans the image for each chip on its own. (A tag points to an index: one entry that lists an image for each chip.)

Do not rely on Grype's exit code alone: `--fail-on` does not fire on a finding of unknown severity, which is why the example ends with the `jq` check. Your vulnerability database may be older or newer than ours, so your result can differ from ours on a different day. Other scanners, such as Trivy, are useful cross-checks.

To see which findings our VEX statements hide, run the scan twice against the same image and the same database snapshot: once with `--vex` and once without. Do not update the database between the runs. For Grype, run `grype db update` once, then run `export GRYPE_DB_AUTO_UPDATE=false` in the same terminal before both runs. The findings that appear only in the run without `--vex` are the ones our statements hide.

## Proof that we ran every scanner

A release is signed only after its scan has passed. The signing step waits for the scan. It does not run if Amazon Inspector, Docker Scout or Google Artifact Analysis could not scan its images, or if one of them found something our VEX statements do not cover. Each release's run is public in [our release workflow's history](https://github.com/fosterstack/cache/actions/workflows/release.yml). On a run's page, the summary of its `compare` job has a "Scanner panel" table. The table lists each image, the scanners that ran on it with the number of packages each one read, and any scanner that did not run. Below it, one line starts with the number of findings our VEX statements do not cover and ends with the number they cover.
