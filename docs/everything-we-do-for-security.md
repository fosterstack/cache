# Everything we do for security

This page lists what runs on the FosterStack Cache repository to keep what you
run safe, one line each, with a link to the file that does it. [SECURITY.md](../SECURITY.md)
is the short policy: what we promise and how to report a vulnerability.

## Source and dependencies

- **Signed commits.** The `main` branch accepts only signed commits, under a
  repository ruleset ([the repository's rules](https://github.com/fosterstack/cache/rules)).
- **Forks run without secrets.** CI runs on `pull_request`, never
  `pull_request_target`, so a fork's code never sees our secrets ([CI](../.github/workflows/ci.yml)).
- **Everything we use is pinned.** Every action in every workflow is named by full
  commit digest, container images by image digest, and outside downloads by checksum.
  Reviewers check this on every pull request.
- **Dependencies are checked daily.** Everything we pin is compared once a day with
  published advisories and malicious-package reports
  ([supply-chain workflow](../.github/workflows/supply-chain.yml)).
- **Updates are automated and read first.** A patch or minor update merges after the
  full checks pass; a major update is first read against its release notes and our
  usage by an automated reviewer ([auto-merge](../.github/workflows/dependabot-auto-merge.yml),
  [reviewer](../.github/workflows/dependabot-reviewer.yml)). A daily job proposes a
  newer Go patch release when one exists ([go-freshness](../.github/workflows/go-freshness.yml)).
- **Code scanning.** `govulncheck` runs on every pull request and every push to
  `main`. CodeQL runs on every pull request, every push to `main` and once a day
  ([CI](../.github/workflows/ci.yml), [CodeQL](../.github/workflows/codeql.yml)).
- **Public score.** OpenSSF Scorecard runs weekly ([Scorecard](../.github/workflows/scorecard.yml)).

## Build

- **One workflow builds every release.** [`release.yml`](../.github/workflows/release.yml)
  is the only way a release is made; nothing that ships is built on a person's
  machine.
- **Each build is its own job.** Every build runs in a fresh GitHub-hosted virtual
  machine with no stored secret, and none shares a machine with a job that signs or
  publishes.
- **Built twice, compared.** A second set of jobs rebuilds the packages and images
  from the same commit, and a job that holds no secret compares the two sets of
  packages before anything is published.
- **Minimal images.** The production and `-fips` images contain a few packages and
  our binary. They have no shell and no package manager.
- **Pinned base packages and tools.** Image packages come from our own archive,
  named by digest and checked against recorded hashes. Build tools are downloaded at
  an exact version and checked against a checksum before they run.
- **Pinned Go toolchain.** The build uses the Go version in `go.mod` and refuses to
  download another.
- **Promoted by digest.** The image that was built and tested is the image that is
  published; it is never rebuilt, and the published digest is checked against the
  tested one.

## FIPS

- **A `-fips` image.** It uses Go's FIPS 140-3 validated cryptographic module, and
  the whole test suite runs in `fips140=only` mode on every pull request and every
  push to `main` ([CI](../.github/workflows/ci.yml), [FIPS](fips.md)).
- **Lint backs it up.** A lint rule rejects third-party cryptographic packages such
  as `golang.org/x/crypto` ([`.golangci.yml`](../.golangci.yml)).
- **Neither check is complete alone.** The test run refuses unapproved cryptography
  only on the paths our tests execute, and the lint rule sees which packages are
  imported, not how they are used, so together they catch mistakes and do not prove
  that no unapproved cryptography remains.

## Scanning

- **Scanners block the release.** The scanner list is one file, and a finding is
  judged against the VEX statements we publish ([scanner list](../.github/policy/scanners.json),
  [scanning.md](scanning.md)).
- **Every pull request, every push to `main`, every day.** [`scan.yml`](../.github/workflows/scan.yml)
  builds the image the release would ship and scans it.
- **A wider daily scan.** Each day main's candidate image is scanned with Grype,
  Docker Scout, Amazon Inspector and Google Artifact Analysis, and the images we
  have already published are rescanned
  ([daily rescan](../.github/workflows/main-candidate-rescan.yml)).
- **An automated audit.** Each day an automated auditor reads every finding against
  the code and our VEX statements and writes up what each one needs
  ([auditor](../.github/workflows/auditor.yml)).
- **Exceptions are public.** The only way to except a finding is an OpenVEX
  statement with a justification, published with each release ([`.vex/`](../.vex/),
  [using our VEX](using-our-vex.md)).

## Release

- **Signed with one key.** One release key held in AWS KMS signs every image,
  package, record and release file, and every signature has an entry in the public
  Rekor log. We use no keyless signing. Only the signing jobs can use the key; the
  build jobs and the publishing job cannot ([verify-images.md](verify-images.md),
  [verify-release.md](verify-release.md)).
- **Signed tags for automatic patches.** The tag of an automatic patch release is
  signed with the release key and verified before it is pushed
  ([release.yml](../.github/workflows/release.yml)).
- **Signed provenance and an SBOM.** Each release carries build provenance naming
  the commit and CI run, and a software bill of materials for each image.
- **VEX with every release.** `fosterstack-cache.openvex.json` ships with each
  release ([using our VEX statements](using-our-vex.md)).
- **Checked before publishing.** The publishing job first verifies the signed record
  of every earlier stage, and then the published digests are pulled anonymously and
  checked ([release.yml](../.github/workflows/release.yml)).
- **Tested as shipped.** The archives and images that will ship run the customer
  scenarios first: Gradle, Maven, Kubernetes and a check that the server makes no
  outbound connections ([check job](../.github/workflows/release.yml)).
- **A nightly full test run.** Suites that pull-request CI skips run every night
  ([full suite](../.github/workflows/full-suite.yml)).

## Runtime

- **No telemetry.** The server sends nothing anywhere, and the release test traces
  the server from its first instruction with outbound traffic denied to show it.
- **No request log.** The only per-request logging is on failure, and it never
  carries a body, a credential or a client address
  ([SECURITY.md](../SECURITY.md#data-handling)).
