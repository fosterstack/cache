# Everything we do for security

This page lists each safeguard on the FosterStack Cache repository that protects
what you run, with a link to the file that does it. It is long because it is written
for your security reviewer; the headings let you skip to what you need.
[SECURITY.md](../SECURITY.md) is the short policy: what we promise and how to report
a vulnerability.

## Source and dependencies

- **Signed commits.** The `main` branch accepts only signed commits. A
  repository rule enforces this ([the repository's rules](https://github.com/fosterstack/cache/rules)).
- **Forks run without secrets.** A fork is someone else's copy of this repository. Our CI
  (the automated checks on every change) starts only when code is pushed, and never uses the
  `pull_request_target` trigger, which runs with this repository's secrets. A push to a fork
  runs in the fork, so its code never sees our secrets ([CI](../.github/workflows/ci.yml)).
- **Everything we use is pinned.** Every action our workflows use is pinned to one exact
  commit. Container images are pinned by digest (the fingerprint that names one exact
  image), and every outside download is checked against a checksum.
- **Updates are read first.** A person or an AI agent reads every dependency update against
  its release notes and against how we use the dependency, and fixes anything it breaks.
  The update merges only after the full checks pass.
- **A watch on the news.** Every six hours an AI agent reads security news for reports
  of a compromised version of any action, tool or Go module we pin. A match opens an issue
  for us to act on.
- **Tests on every push.** Every push to every branch runs our unit tests and integration tests on
  both chips (amd64 and arm64), the FIPS-only test run described below, lint and CodeQL. If any of
  them fails, the change cannot merge and cannot be released ([CI](../.github/workflows/ci.yml)).
- **Code scanning.** `govulncheck` (the Go project's vulnerability checker) and
  CodeQL (GitHub's tool that reads source code for security bugs) run on every push to
  every branch, so every pull request is scanned too. CodeQL scans our Go code and our workflow
  files ([CI](../.github/workflows/ci.yml)).
- **Public score.** OpenSSF Scorecard, a public rating of a project's security
  practices, runs weekly and publishes its result ([Scorecard](../.github/workflows/scorecard.yml)).

## Build

- **Built in CI only.** Our release workflow, [`release.yml`](../.github/workflows/release.yml),
  is the only way a release is made; nothing that ships is built on a person's
  machine. It starts only from a pushed version tag and takes no inputs, so nothing but the
  tagged commit decides what it builds.
- **The release checks its commits before it builds.** Every commit the release adds to
  `main` must be signed, by a key we list or by GitHub's own key for changes made on its
  website. CI must have passed on the commit it builds ([release-tag-verify.sh](../bin/release-tag-verify.sh)).
- **Every build job runs on a fresh GitHub-hosted runner.** No build or release job runs on a machine of ours. No build job holds a stored secret, and none shares a machine with a job that signs or publishes ([release.yml](../.github/workflows/release.yml)).
- **Built twice, compared.** CI builds the images first, and those are the images we
  test. The release workflow builds them again from the same commit. A job that cannot
  reach the release key (the key that signs our releases) checks that the two builds match, bit for bit, before anything
  is signed or published.
- **Three packages per image, no base image.** The production and `-fips` images each hold three packages: our program, a few base system files and time zone data. [apko](https://github.com/chainguard-dev/apko), a tool that builds container images from packages, builds them from scratch, not on top of another image. There is no shell and no package manager ([apko.yaml](../build/apko.yaml), [apko-fips.yaml](../build/apko-fips.yaml)).
- **No CA certificate bundle.** Neither image carries one, so the server cannot open a verified TLS connection to any outside server. It makes no such connection. It serves HTTPS only with the certificate and key you give it ([SECURITY.md](../SECURITY.md#data-handling)).
- **Package and image builds run with no network.** The package build and the image assembly each run with the network cut off. They use only pinned inputs: packages from our archive, checked against hashes we recorded; a pinned Go toolchain; and lock files ([build-apk.sh](../bin/build-apk.sh), [assemble-image.sh](../bin/assemble-image.sh)). The steps that set up the build machine, such as installing the pinned build tools, still use the network.
- **Each package builds in a sandbox.** We build packages with melange, a package build tool. It builds each one inside a bubblewrap sandbox (an isolated space on the build machine) with the network cut off. Witness, a tool that records what each build step read and produced, records the build from outside the sandbox. In every release build, test recipes run in that same sandbox and try to break out: they try to read or change Witness's record, read a folder of keys, find the build machine's access token in their environment, or reach the network. If any attempt gets through, the build stops ([build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh), [release.yml](../.github/workflows/release.yml)).
- **Pinned base packages and tools.** Image packages come from our own archive,
  named by digest. Each one is checked against its recorded hash and its signing key before
  an image is assembled. We check a signing key, not a certificate. Build tools are downloaded at
  an exact version and checked against a checksum before they run.
- **Pinned Go toolchain.** The build uses the Go version in `go.mod` and refuses to
  download another.
- **Promoted by digest.** The image we built and tested is the image we publish. The
  release copies it by its digest from our private registry, and we check that the
  published image's digest matches the tested one.
- **Encrypted transfers.** Every download and every push that leaves a build machine uses
  HTTPS, with certificate checks on. We do not set the TLS version: it is the default of the
  tools and of GitHub's runners.
- **Build records, signed by a stage that builds nothing.** Every build and check step uses [Witness](https://github.com/in-toto/witness) to record its commit, and the digests of its inputs and outputs. The release's signing stage runs none of the build's code. It checks each record against the files it received, then signs the record with the release key ([publish.yml](../.github/workflows/publish.yml#L135), [verify-release.md](verify-release.md)).

## FIPS

- **A `-fips` image.** FIPS 140-3 is the US government standard for cryptographic
  modules. The `-fips` image uses Go's FIPS 140-3 validated cryptographic module. On
  every push to every branch, the whole test suite runs in Go's `fips140=only` mode,
  which makes cryptography outside that module fail, on both chips (amd64 and arm64) ([CI](../.github/workflows/ci.yml), [FIPS](fips.md)).
- **`-fips` refuses weak TLS 1.2.** The `-fips` image rejects a TLS 1.2 connection that does not use the Extended Master Secret extension, which FIPS requires for TLS 1.2. Every release checks this ([check-fips.sh](../bin/check-fips.sh)).
- **Lint backs it up.** A lint rule (an automatic check of our code) rejects third-party cryptographic packages such
  as `golang.org/x/crypto` ([`.golangci.yml`](../.golangci.yml)).
- **What the two checks do not prove.** The test run refuses unapproved cryptography
  only in the code our tests run. The lint rule sees which packages we import, not how
  we use them. Together they catch mistakes, but they do not prove that no unapproved
  cryptography remains.

## Scanning

- **Scanners block changes and releases.** We judge each finding against the VEX
  statements we publish. A VEX statement says whether one vulnerability affects our
  image, and why. [scanning.md](scanning.md) lists which scanners run at each point
  ([scanner list](../.github/policy/scanners.json)).
- **Every push, to every branch.** Our [CI workflow](../.github/workflows/ci.yml)
  builds both images we ship, production and `-fips` (the FIPS section above
  explains it), for both chips (amd64 and arm64). It uses the same build code as a
  release. We scan the images with Grype and OSV-Scanner, and OSV-Scanner also
  checks the Go libraries our code uses. A finding of any severity stops the build, so the
  change cannot merge, unless we have published a VEX statement for it. If the scans pass, we store the
  images, unsigned, in a private registry that customers cannot pull from. Nothing
  from this step is released to customers.
- **Every release, before it is signed.** Our [release workflow](../.github/workflows/release.yml)
  scans the exact images it built with Amazon Inspector, Docker Scout and Google
  Artifact Analysis. Google Artifact Analysis scans only the amd64 images, in this
  scan and in the daily scan below. The release is not signed
  if a scanner could not run, or if it found something our VEX statements do not
  cover ([scanning.md](scanning.md#proof-that-we-ran-every-scanner)).
- **[A daily scan.](https://fosterstack.com/cve-audit/)** Every day, all five scanners scan the images of our latest
  release again. We check each finding against our code. The fix, or a VEX statement
  that says why our image is not affected, ships in a patch release
  ([how we scan our images](scanning.md)).
- **Exceptions are public.** The only way we set a finding aside is a VEX
  statement that gives the reason, published with each release ([`.vex/`](../.vex/),
  [using our VEX](using-our-vex.md)).

## Release

- **Signed with one key.** One RSA release key, held in AWS KMS (Amazon's key storage
  service), signs every image, package, record and release file. Every signature uses one
  algorithm, RSA PKCS #1 v1.5 with SHA-256, and the signing step refuses any other. Every
  signature has an entry in Rekor, a public log of signatures. Only one job can use the key:
  the job that signs and publishes the release, which builds nothing and runs in a GitHub
  environment of its own. The build jobs and the scan job cannot ([verify-release.md](verify-release.md)).
- **The release key is signed by an offline root key.** A manifest signed by a root key we
  keep offline names the release key, so you can check the key before you trust it
  ([check the release key](verify-key.md)).
- **Checkable without a network.** You can check a release online, with our public key and
  its Rekor entries. An air-gapped site carries the files across and checks them again inside
  the gap with our public key alone ([verify again inside the gap](offline-install.md#verify-again-inside-the-gap)).
  That is why we never sign with short-lived keyless certificates: a keyless signature is
  checked against Sigstore's trust root, which is hard to carry into an air-gapped network,
  while a public key works anywhere.
- **Release tags are protected.** Minor and major release tags are signed. Every release tag is protected: a repository rule stops anyone moving or deleting it ([the repository's rules](https://github.com/fosterstack/cache/rules)).
- **Signed provenance and an SBOM.** Each release carries build provenance (a signed
  record of how it was built) and a software bill of materials (SBOM, the list of what is
  in an image) for each image. Our provenance is in the SLSA Provenance format. It names
  what was built by its SHA-256 digest, and names the commit and the release run that built
  it. You check it with cosign and our public key ([verify-release.md](verify-release.md#3-provenance)).
  We find the release run it names in GitHub's own list of successful runs.
- **The full record is published, signed.** Beside the provenance, each release page
  carries the list of packages each image was assembled from, an SBOM for each image and
  for the program's Go modules, and each build step's record of what it read. They stay on
  that page. The tool that assembles the
  image writes its SBOM as it builds, so the list comes from the build itself, not from a
  scan of the finished image. [SLSA's blog](https://slsa.dev/blog/2022/05/slsa-sbom)
  explains why that matters.
- **VEX with every release.** `fosterstack-cache.openvex.json` ships with each
  release ([using our VEX statements](using-our-vex.md)).
- **Every stage is verified before anything is published.** Before it is given any credential for the image registries, the publishing job verifies the signed record of every earlier stage, in order. After publishing, it downloads the published images and checks their digests ([publish.yml](../.github/workflows/publish.yml#L177)).
- **Tested as shipped.** Before a minor or major release, the images that will
  ship run the same scenarios our customers do: Gradle, Maven and Kubernetes. A test
  also shows that the server makes no outbound connections. AI testing agents then use
  the running image as our customers would, and try to break it ([promote.yml](../.github/workflows/promote.yml)).
  We run no dynamic (DAST) scanner; those break attempts are the nearest thing.
  A patch release gets the tests CI runs on every change. The release then checks
  that it ships the tested images.
- **Our promises, mapped to tests.** One generated page lists each of our requirements, its acceptance criteria and the tests that prove them ([traceability.md](quality/traceability.md)).

## Runtime

- **No telemetry.** The server sends nothing anywhere. To show it, a release test
  runs the server with all outbound traffic blocked, and traces it from its first
  instruction.
- **No request log.** The only per-request logging is on failure, and it never
  carries a body, a credential or a client address
  ([SECURITY.md](../SECURITY.md#data-handling)).

## How this lines up with the standards

We read these documents and built the release with them in mind. The table quotes
each section, says what we do, and links to where it happens. We followed each section
where it applies. This is not a claim that we are compliant with, or certified
against, any of them.

| Standard and section | What it says | What we do | Where |
| --- | --- | --- | --- |
| [SLSA v1.2 Build L3, Isolated](https://slsa.dev/spec/v1.2/build-requirements#isolated) | "an ephemeral build environment MUST be provisioned for each build" | Each build job runs on its own fresh GitHub-hosted virtual machine, which is destroyed when the job ends. | [release.yml](../.github/workflows/release.yml) |
| SLSA v1.2 Build L3, Isolated | "It MUST NOT be possible for a build to access any secrets of the build platform, such as the provenance signing key" | Build jobs hold no stored secret and no identity token. Each package also builds inside a bubblewrap sandbox. In every release build, a test recipe tries to break out of it: to read Witness's record, a folder of keys or the build machine's access token, or to reach the network. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh) |
| [SLSA v1.2 Build L3, Provenance is Unforgeable](https://slsa.dev/spec/v1.2/build-requirements#provenance-unforgeable) | "Such secret material MUST NOT be accessible to the environment running the user-defined build steps." | The release key stays in AWS KMS. Only the signing job can ask KMS to sign with it; no build job can. | [publish.yml](../.github/workflows/publish.yml#L20) |
| [NIST SP 800-204D](https://doi.org/10.6028/NIST.SP.800-204D) 5.1.1, Secure Build | "the use of a secure isolated platform for performing the build" | Isolated virtual machines, plus the sandbox above. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 5.1.1, Secure Build | "a process with a higher level of trust or isolation than the build itself" | Witness records each build step. The signing stage, which builds nothing, checks those records and signs them. | [witnessed.sh](../bin/witnessed.sh), [chain-verify.py](../bin/chain-verify.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 4.2, Entities That Need Trust in CI/CD Pipelines | "The inputs and outputs of each build step should be verified to ensure that the correct steps have been executed by the expected component or entity." | Before the signing stage signs a stage's record, it checks the record against the files the record names. Every record is checked again before anything is published. | [release-verify.sh](../bin/release-verify.sh), [chain-verify.py](../bin/chain-verify.py) |
| [NIST SP 800-204C](https://doi.org/10.6028/NIST.SP.800-204C) 4.6, Securing the CI/CD Pipeline | "signing the release artifact during each required CI/CD stage" | Each build step of the release records what it made or checked: the packages of each chip, the images, and the govulncheck scan. The signing job checks each record against the files it names and signs it with the release key. | [release.yml](../.github/workflows/release.yml), [publish.yml](../.github/workflows/publish.yml#L135) |
| [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) SC-39, Process Isolation | "Maintain a separate execution domain for each executing system process." | One virtual machine per job, and one sandbox per package build. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) |
| NIST SP 800-53 Rev. 5 SA-15, Development Process, Standards, and Tools | "Require the developer of the system, system component, or system service to follow a documented development process" | The release process is written down here and in the release guide. | [verify-release.md](verify-release.md) |
| NIST SP 800-53 Rev. 5 SI-7, Software, Firmware, and Information Integrity (and SI-7(1), Integrity Checks) | "Employ integrity verification tools to detect unauthorized changes to the following software, firmware, and information" | Before images and packages are signed or published, they are checked against the digests the build stage recorded. After publishing, the published digests are read back and checked. | [release-publish.sh](../bin/release-publish.sh), [release-verify.sh](../bin/release-verify.sh) |
| NIST SP 800-53 Rev. 5 SC-12, Cryptographic Key Establishment and Management | "Establish and manage cryptographic keys when cryptography is employed within the system" | One release key, held in AWS KMS. Our workflows reach it only through short-lived sign-ins (federation), never through a stored credential. | [publish.yml](../.github/workflows/publish.yml#L28) |
| NIST SP 800-53 Rev. 5 SC-13, Cryptographic Protection | "Implement the following types of cryptography required for each specified cryptographic use" | The `-fips` image uses Go's FIPS 140-3 module, and every release checks it starts in that mode. | [melange-fips.yaml](../build/melange-fips.yaml), [check-fips.sh](../bin/check-fips.sh) |
| [Executive Order 14028](https://www.federalregister.gov/documents/2021/05/17/2021-10460/improving-the-nations-cybersecurity) section 4(e)(i)(A) | "using administratively separate build environments" | Building, scanning and signing run in separate jobs. One job signs and publishes, and no build job shares a machine with it. | [release.yml](../.github/workflows/release.yml), [publish.yml](../.github/workflows/publish.yml#L20) |
| [NIST SSDF SP 800-218](https://doi.org/10.6028/NIST.SP.800-218) PO.5.1 | "Separate and protect each environment involved in software development." | Each job holds only what its own work needs; the credentials a stage needs exist only in that stage. | [release.yml](../.github/workflows/release.yml) |
| NIST SP 800-218 PO.5.2 | "Secure and harden development endpoints (i.e., endpoints for software designers, developers, testers, builders, etc.) to perform development-related tasks using a risk-based approach." | The machines that build get the least access their work needs: no workflow permissions unless a job asks for them, no credential left saved after the code is checked out, and the network cut off while each package builds. | [release.yml](../.github/workflows/release.yml), [build-apk.sh](../bin/build-apk.sh) |
| NIST SP 800-218 PS.2.1 | "Make software integrity verification information available to software acquirers." | Each release carries signed checksums and signatures, each with its Rekor entry, and the verify guide shows how to check them with the public key. | [release-signatures.sh](../bin/release-signatures.sh), [release-assets.sh](../bin/release-assets.sh), [verify-release.md](verify-release.md) |
| NIST SP 800-218 PS.3.2 | "Collect, safeguard, maintain, and share provenance data for all components of each software release" | Each release carries build provenance signed with the release key, and a software bill of materials for each image. | [publish.yml](../.github/workflows/publish.yml#L145), [assemble-image.sh](../bin/assemble-image.sh) |
| NIST SP 800-218 PW.4.4 | "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." | When an image is built, each package that goes into it is checked against a checksum we recorded for it in advance. Every day we scan the images of our current release for known vulnerabilities. | [assemble-image.sh](../bin/assemble-image.sh), [scanning.md](scanning.md) |
| NIST SP 800-218 PW.7.2 | "Perform the code review and/or code analysis based on the organization’s secure coding standards, and record and triage all discovered issues and recommended remediations in the development team’s workflow or issue tracking system." | CodeQL is GitHub's tool that reads source code to find security bugs. It analyses our Go code and our GitHub Actions workflow files. Every change is analysed this way before it is merged. Each problem CodeQL finds is saved as an alert on this repository's Security and quality tab on GitHub. That list is not public. GitHub shows it only to the people who look after this repository. | [ci.yml](../.github/workflows/ci.yml) |
| NIST SP 800-218 RV.1.1 | "Gather information from software acquirers, users, and public sources on potential vulnerabilities in the software and third-party components that the software uses, and investigate all credible reports." | Every day the images of our current release are scanned against public vulnerability data. Anyone can report a problem to us privately through GitHub. | [scanning.md](scanning.md), [SECURITY.md](../SECURITY.md#L5) |
| [FedRAMP 20x KSI-SVC-05](https://github.com/FedRAMP/docs-alpha/blob/main/FRMR.KSI.key-security-indicators.json), Resource Integrity (release 25.12A) | "Use cryptographic methods to validate the integrity of machine-based information resources." | Signed images, packages, records and provenance, and the digest checks above. | [release-verify.sh](../bin/release-verify.sh), [release-publish.sh](../bin/release-publish.sh) |

### What we do not claim

- Per-build hardware separation (SC-39(1), "Implement hardware separation mechanisms to facilitate process isolation.") is not something GitHub-hosted runners let us show.
- The release pipeline's own signing tools are not claimed to be FIPS-validated.
- Hardening the virtual machine itself is GitHub's part. Our builds run on GitHub's hosted runners, and we cannot show whether those machines meet a hardened baseline.
