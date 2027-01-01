# Changelog

This file lists what each patch release of FosterStack Cache fixes. A patch release fixes bugs and security flaws and
adds no features ([more about patch releases](docs/patch-releases.md)).

Each patch release has its own section here, headed by its version number (vX.Y.Z). The same text is that release's
notes on this repository's GitHub Releases page.
A release whose notes there link to its README and docs instead has no section here.

For each fix, the section gives:

- the CVE id, the public identifier of the vulnerability
- the package that had it, with its old and new version
- the severity
- which of our images it affects

The section also lists each VEX statement we added or changed. A VEX statement is our published note on whether a
vulnerability your scanner reports affects our images ([how to use them](docs/using-our-vex.md)). Last, it says that
nothing else behaves differently from the release before it.

## v0.6.2 <!-- pinned: historical -->

This release corrects our VEX statements. The server works exactly as before.

We removed four statements about packages that are not in our images:

- CVE-2025-60876, CVE-2025-46394 and CVE-2024-58251, about BusyBox 1.37.0. Our images do not contain BusyBox. <!-- pinned: upstream -->
- CVE-2026-111943, about version 1.27.2 of the Go standard library. Our images are built with Go 1.27.5, which has the fix. <!-- pinned: upstream -->

This release has no VEX statements, so you have nothing to load into your scanner. Nothing else behaves differently from the release before it.

## v0.5.17 <!-- pinned: historical -->

This release changes only our build and release tooling, and the version number. The server and the images work exactly as before, so you don't need to upgrade for it.

- Build: we updated some of the packages our build tools run on. None of them is in the images.
- Build: we updated the GitHub action that signs in to Google Cloud for the release scans, from 3.0.0 to 3.1.0. <!-- pinned: upstream -->
- Build: we updated the GitHub action that gives our workflows short-lived GitHub access, from 3.4.0 to 3.5.0. <!-- pinned: upstream -->

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.16 <!-- pinned: historical -->

This release changes only our build and release tooling, some documentation, and the version number. The server and the images work exactly as before, so you don't need to upgrade for it.

- Build: a fix to our documentation can now go out without a new release.
- Docs: on two security pages, we corrected links to the workflow file that signs and publishes each release.

## v0.5.15 <!-- pinned: historical -->

This release changes only the tool that builds the images, and the version number. The server and the images
work exactly as before.

- Build: the release checks now read Docker Scout's SARIF report instead of its GitLab report, which crashes on any image with a finding. <!-- pinned: upstream -->

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.14 <!-- pinned: historical -->

This release changes only the README, and the version number. The server and the images work exactly as before.

- Docs: the README now opens with what the cache is for: faster builds, from a cache you can trust.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.13 <!-- pinned: historical -->

The server and the images
work exactly as before.

- Build: we updated Docker Scout, one of the scanners the release checks run, from 1.26.0 to 1.30.0. <!-- pinned: upstream -->

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.11 <!-- pinned: historical -->

This release changes only the tool that builds the images, and the version number. The server and the images
work exactly as before.

- Build: we fixed the weekly update of the packages our images are built from, which stopped on a package name with capital letters.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.10 <!-- pinned: historical -->

This release changes only the tool that builds the images, and the version number. The server and the images
work exactly as before.

- Build: we updated the AWS sign-in action that the release scans use, from 6.3.2 to 6.3.3. <!-- pinned: upstream -->

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.9 <!-- pinned: historical -->

This release changes only comments and notes in the source files, and the version number. The server and the
images work exactly as before.

- Source: comments and notes in the build scripts, policy files, tests and requirements list now say what you
  can check for yourself, and no longer refer to our internal records. Where a requirement named the person who
  approves releases, it now says "release manager".
- Docs: [the quality traceability page](docs/quality/traceability.md) is generated from the requirements list,
  so a few of its lines now read differently.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.8 <!-- pinned: historical -->

This release changes only documentation and the version number.

- Docs: [Verify a release](docs/verify-release.md) now works as written with current cosign. It names the
  cosign version you need, adds the option that lets cosign 3.1 and later find our image signatures, lists
  the files to download from the release page, and says where the image digests come from.
- Docs: [Controls: how our build and images are made and checked](docs/controls.md) uses the same image check,
  and its `/statusz` command now signs in. Each command on the page was run against a published release.
- Docs: [Migrate off Build Cache Node in 30 minutes](docs/migrate-from-bcn.md) no longer names an old version
  when it says the server is free.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.7 <!-- pinned: historical -->

This release changes only documentation and the version number.

- Docs: [Everything we do for security](docs/everything-we-do-for-security.md) adds the safeguards it did
  not list yet: what starts a release and what it checks first, the signing algorithm, the offline root key,
  checking a release without a network, what the provenance and the published record hold, how packages are
  checked, encrypted transfers, the tests on every push, the testing agents' break attempts, and two limits:
  the build machine's own setup steps use the network, and we cannot show that GitHub's runners meet a
  hardened baseline. It also says plainly which release tags are signed: minor and major release tags are
  signed, and every release tag is protected from being moved or deleted.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.

## v0.5.6 <!-- pinned: historical -->

Fixes:

- Each image now has an SBOM (software bill of materials) for each chip that lists every package in it:
  `production-amd64.sbom.json`, `production-arm64.sbom.json`, `fips-amd64.sbom.json` and `fips-arm64.sbom.json`,
  each signed with a `.bundle`. They replace `production.sbom.json` and `fips.sbom.json`, which named the two chip
  images but no package. If a script of yours verifies those two files, change it to the new names.
- The images set the variable `SSL_CERT_FILE` to a certificate file they do not contain. The variable is now empty.
  The images hold no certificate bundle, as before.
- Docs: [Verify a release](docs/verify-release.md) checks the new SBOMs, says how to check an apk package's
  signature, and says why an apk's digest differs from the file's `sha256sum`.
  [Controls](docs/controls.md) lists the packages from the new SBOMs.
  [Installing on disconnected networks](docs/offline-install.md) says where to get `cosign` and `jq`, and that the
  health check needs an HTTP client.

No VEX statement was added or changed. Nothing else behaves differently from the release before it.
