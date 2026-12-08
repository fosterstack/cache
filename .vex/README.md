# VEX statements

This directory is the **single source of truth** for every scanner exception
FosterStack Cache claims. If a CVE is reported against a release artifact and we
ship anyway, the reason is a statement in
[`fosterstack-cache.openvex.json`](fosterstack-cache.openvex.json) — nowhere else.

## The rule

No VEX statement, no exception, no push. The release gate blocks on a known CVE at
**any** severity; a published VEX statement is the only thing that changes that
outcome.

A tool-specific ignore — a `.snyk` policy entry, a scanner suppression, anything of
that shape — **must reference the statement ID that governs it** and may never stand
alone. A suppression nobody can trace back to a published claim is indistinguishable
from someone quietly turning a scanner down.

## How it is consumed

This file holds all our statements in one document. To add an exception (a finding we have shown
does not affect our images), we add a statement to the document's `statements` list and raise its
`version` number.

Our statement match is our own check of a scanner's findings against this file. A statement covers a
finding when all of these hold:

- its status is `not_affected` or `fixed`;
- it names the finding's vulnerability, by the same ID or by another ID for the same vulnerability;
- it names our image or our Go module;
- if it lists packages (its `subcomponents`), one of those entries has the finding's package name and
  version.

A statement whose status is `affected` also covers a finding when the last three conditions above hold
and the scanner reports no fix for it: that one finding then no longer stops the release, and the image
ships with that vulnerability still in it, while this file, which holds the statement, ships with the release.

A covered finding is set aside. Every other finding stays.

We scan our images at three points: on every change we push, on every release, and every day on the
images of our latest release. This table shows which scanners run at each point and how each one is
given this file:

| When | Scanner | How this file is applied |
|---|---|---|
| Every change we push | Grype | Grype reads the file itself: we pass it with `--vex`. Any finding Grype still reports then goes through our statement match. |
| Every change we push | OSV-Scanner | OSV-Scanner cannot read the file. Each of its findings goes through our statement match. |
| Every release | Amazon Inspector, Docker Scout, Google Artifact Analysis (amd64 images only) | Each scanner's findings go through our statement match. |
| Every day, on our latest release | Grype, Docker Scout | Grype gets the file with `--vex`. Docker Scout gets it with `--vex-location`. |
| Every day, on our latest release | OSV-Scanner, Amazon Inspector, Google Artifact Analysis (amd64 images only) | Each scanner's findings go through our statement match. |

It ships as a release asset, so anyone auditing an artifact gets our claims alongside
the SBOM and the provenance rather than having to take the scan result on faith.

[How our VEX statements are made](../docs/how-our-vex-is-made.md) explains how the daily scan leads to them.

## The same statements, three ways

Every release also carries two files
generated at release time from this one OpenVEX file and the
release's own image digests — never edited by hand:

| File | For | Statements |
|---|---|---|
| `fosterstack-cache.openvex.json` | scanners that read OpenVEX | the source |
| `fosterstack-cache-<version>.inspector-filters.json` | Amazon Inspector suppression rules (`aws inspector2 create-filter`, one rule per call) | one rule for each product scope and package that a suppressible statement (`not_affected`, `fixed`) names, and none for `affected`, `under_investigation` or a statement that names no package, each scoped by its CVE, by the released image digests the statement covers and, when the statement names a package (e.g. the golang-jwt/jwt/v4 module, or the Go standard library as `pkg:golang/stdlib@<version>`), by that package and version | <!-- pinned: upstream -->
| `fosterstack-cache-<version>.csaf.json` | `gcloud artifacts vulnerabilities load-vex` | each OpenVEX statement about this release's images (except a Go standard library version the release is not built with, which it omits), as a CSAF 2.0 VEX document, each with its own scope: a whole-image statement names the image digests; a package statement names that package inside each image |

In other words: the OpenVEX file keeps every statement; the CSAF file carries every statement
about this release's images, less a Go standard library version the release is not built with;
the Inspector file carries one rule for each product scope and package that a suppressible statement (not_affected, fixed) names,
less that same version, and none for affected, under_investigation or a statement that names no package.

The Google VEX upload is a **preview feature** of Google Cloud
(`gcloud artifacts vulnerabilities load-vex`); whether our CSAF file loads there is
tested on the release candidate, not assumed.
Google's loader matches the file to the image path you load it for, and applies one image per load, so
name the digest you run (one of this release's digests, listed in `release-manifest.json`) and your own image path:
`jq --arg u "$IMAGE" --arg d "$DIGEST" '.product_tree.branches |= map(if (.product.product_identification_helper.purl | startswith("pkg:oci/cache@" + $d + "?")) then .name = $u else . end)' <file> > vex-for-my-image.json`,
then `gcloud artifacts vulnerabilities load-vex --source=vex-for-my-image.json --uri="$IMAGE@$DIGEST"` — the
statements then bind to that digest only. Google applies whole-image statements only; a statement that names a package
inside the image (our one statement, scoped to the golang-jwt/jwt/v4 module) is carried in the file but not applied by Google's loader —
the conservative direction (it never hides a finding the statement does not cover).

All three files are listed, with their sha256, in the release's `release-manifest.json`,
which the release already signs and attaches to every image. That is how to check a
downloaded file is ours — no separate signature.

Our own pipeline keeps filtering every scanner's results against
`fosterstack-cache.openvex.json` itself; the generated forms are for customers' tools.

## Writing a statement

`status` and `justification` are not interchangeable, and the difference is what a
reader is entitled to check:

- **`component_not_present`** — the vulnerable component is not in the artifact at
  all. Verify against what shipped: `go version -m <binary>` lists
  every linked module, and `go.sum` / `go list -deps ./...` show the build. A module
  appearing only in `go mod graph` is *not* in the binary.
- **`vulnerable_code_not_in_execute_path`** — the component ships, but the vulnerable
  symbol is unreachable. Verify with `govulncheck`, which does the reachability
  analysis rather than matching version ranges. This is the weaker claim of the two
  and needs re-checking whenever the call graph changes.

State the evidence in `impact_statement` as a command a reader can run. A statement
that cannot be independently reproduced is an assertion, not an attestation.

## Which images a statement covers (one grammar)

A statement's image product is `pkg:oci/cache?repository_url=ghcr.io/fosterstack/cache` (`repository_url`
first and written out, not percent-encoded; the generator of the three forms refuses the same product
spelled any other way, because the other readers would ignore it), with at most two
more qualifiers: `variant=production` or `variant=fips`, and `arch=amd64` or `arm64`. Every reader of this
file (the pull-request gate, the scanner panel, the rescan's matcher and the generator of the three forms)
reads it the same way: the query is split on `&` as written (no percent-decoding), every part is `key=value`
with a value, the keys are only `repository_url`, `variant` and `arch` in lower case, each at most once. A
product written any other way (a blank, repeated, upper-case, encoded or unknown qualifier, `variant=debug`,
an unknown architecture) is not accepted: the readers that skip a product cover nothing with it and the
readers that refuse a document stop, so a malformed statement never widens a suppression.

- `variant=` covers the index and both children of that variant; `arch=` covers the children of that
  architecture in both variants (an index has no one architecture); both together name one child.
- Prefer scoping a statement by the package it names (a `subcomponents` entry) over scoping it by image: a
  package-scoped statement is applied by every scanner.
- **Known limit:** Grype's own `--vex` option ignores the `variant=` and `arch=` qualifiers. Our statement
  match reads them. On every change we push, each finding Grype still reports goes through our statement
  match. So at that point, a statement scoped by `variant=` or `arch=` applies to the images it names and to
  no others. The same is true on every release, because every finding of all three release scanners goes
  through our statement match. In the daily scan, Grype and Docker Scout get the file as it is, and neither
  of them reads these qualifiers. So do not count on Grype or Docker Scout applying a statement scoped this
  way. If one of them leaves the finding in, the finding is reported, so the scan shows more, never less.
  No statement is scoped this way today.
