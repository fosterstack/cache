# VEX statements

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven; the [README](../README.md) has the details.
A VEX (Vulnerability Exploitability eXchange) statement is a short, machine-readable record about one known
vulnerability: whether it affects our images, and why. This folder holds all of ours, in one OpenVEX file,
[`fosterstack-cache.openvex.json`](fosterstack-cache.openvex.json). OpenVEX is a common VEX format that many
scanners read. This page is for anyone who checks our images for known vulnerabilities. It says what you can rely
on, which of our scans use the file, and which VEX files each release carries.

## What you can rely on

Every exception we claim to a scanner's findings is a statement in this file, and nowhere else. If a scanner reports
a known vulnerability (a CVE) in one of our images and we release the image anyway, the reason is a statement here.

A finding at **any** severity stops a release. A published statement is the only thing that changes that outcome.

Any ignore rule we keep for one scanner, such as a `.snyk` policy entry or a scanner's own suppression setting, names
the statement behind it. No such rule stands alone.

## How our scans use this file

Our scans check each finding against this file with our own check, called the statement match below. A statement
covers a finding when all of these hold:

- its status is `not_affected` (the vulnerability does not affect the image) or `fixed` (the image carries the fix);
- it names the finding's vulnerability, by the same ID or by another ID for the same vulnerability;
- it names our image or our Go module (the Go code of our program);
- if it lists packages (its `subcomponents` field), one of them has the finding's package name and version.

A statement whose status is `affected` says the vulnerability does affect the image. It also covers a finding when
the last three conditions above hold and the scanner reports no fix for it. That finding then no longer stops the
release. The image ships with the vulnerability still in it, and this file, with the statement, ships with the
release.

A finding a statement covers is left out of the scan's result. Every other finding counts.

We scan our images at three points:

- on every change we push to any branch except main, since a change reaches main only after its images were built
  and scanned on the branch it came from;
- on every release;
- every day, on the images of our latest release.

This table shows which scanners run at each point and how each one is given this file:

| When | Scanner | How this file is applied |
|---|---|---|
| Every change we push, except to main | Grype | Grype reads the file itself; we pass it with `--vex`. Any finding Grype still reports then goes through our statement match. |
| Every change we push, except to main | OSV-Scanner | OSV-Scanner cannot read the file. Each of its findings goes through our statement match. |
| Every release | Amazon Inspector, Docker Scout, Google Artifact Analysis (amd64 images only) | Each scanner's findings go through our statement match. |
| Every day, on our latest release | Grype | Grype gets the file with `--vex`. |
| Every day, on our latest release | Docker Scout | Docker Scout does not apply the file, and its findings do not go through our statement match. So it can report a finding that a statement covers. |
| Every day, on our latest release | OSV-Scanner, Amazon Inspector, Google Artifact Analysis (amd64 images only) | Each scanner's findings go through our statement match. |

This file is attached to every release, next to the SBOM (the list of what is in each image) and the provenance (the
signed record of how the release was built). So you can check our claims yourself, instead of taking a scan result
on faith.

[How our VEX statements are made](../docs/how-our-vex-is-made.md) explains how the daily scan leads to them.

## The three VEX files of each release

Each release carries three VEX files. We make two of them when the release is built, from the OpenVEX file and the
release's image digests (the `sha256:` values that name each exact image). Nobody edits them by hand. In the file
names, `<version>` is the release's version, such as `vX.Y.Z`.

| File | For | What it holds |
|---|---|---|
| `fosterstack-cache.openvex.json` | Scanners that read OpenVEX | Every statement. This is the source of the other two. |
| `fosterstack-cache-<version>.inspector-filters.json` | Amazon Inspector, as suppression rules (rules that hide a finding in your account) | One rule for each package that a `not_affected` or `fixed` statement names, for each set of images the statement covers. Each rule names the CVE, the release's image digests the statement covers, and the package and its version. An example of a package is BusyBox, or the Go standard library as `pkg:golang/stdlib@<version>`. A statement that names no package gets no rule. So does a statement whose status is `affected` or `under_investigation`. |
| `fosterstack-cache-<version>.csaf.json` | Google Artifact Analysis | Each statement about this release's images, in CSAF 2.0, a second VEX format, which Google reads. A statement about a whole image names the image digests. A statement about a package names that package inside each image. |

The CSAF file and the Inspector file both leave out any statement about a Go standard library version that the
release is not built with.

Google's VEX upload (`gcloud artifacts vulnerabilities load-vex`) is a **preview feature** of Google Cloud. Google's
loader applies the file to one image at a time: the image path and digest you load it for.
[Google Artifact Analysis](../docs/using-our-vex.md#google-artifact-analysis) gives the commands. Google's loader
applies only statements about a whole image. It skips a statement that names a package inside the image, so Google
can still report that finding. Google never hides a finding that a statement does not cover.

Before you use a downloaded file, check that it is ours. Each release signs a list of the three files' sha256
checksums and attaches it to every image.
[Get the files for your release](../docs/using-our-vex.md#get-the-files-for-your-release) gives the commands that
download the files and check them against that signed list.

Our own scans always check findings against `fosterstack-cache.openvex.json` itself. The two other files are for
your scanners.

## Statements about one image variant or chip

A statement can name a package, and it can also name one image variant (production or `-fips`, the two images each
release ships) or one chip architecture (amd64 or arm64). Grype, Amazon Inspector and our statement match apply a
statement that names a package; Google's loader does not. Grype's own `--vex` option ignores the variant and the
architecture, and applies such a statement to every image. None of our statements names a variant or an
architecture.
