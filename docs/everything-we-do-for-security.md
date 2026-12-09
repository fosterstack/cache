# Everything we do for security

FosterStack Cache is a self-hosted remote build cache for Gradle and Maven, shipped as container images and download archives ([README](../README.md)). This page lists each safeguard in how we build and ship it, with a link to the file that does it. It is long because it is written for your security reviewer; the headings let you skip to what you need. [SECURITY.md](../SECURITY.md) is the short policy: what we promise and how to report a vulnerability.

## Source and dependencies

The `main` branch accepts only signed commits: each commit carries a signature made with its author's key. A repository rule enforces this ([the repository's rules](https://github.com/fosterstack/cache/rules)).

Forks run without our secrets. A fork is someone else's copy of this repository. Our CI (the automated checks on every change) runs only when code is pushed to this repository. It never uses GitHub's `pull_request_target` trigger, which would run a fork's code with this repository's secrets. A push to a fork runs in the fork, so its code never sees our secrets ([CI](../.github/workflows/ci.yml)).

Everything we use is pinned to one exact version. Our workflows are the automated jobs GitHub runs for us. Each action they use, a reusable step published on GitHub, is pinned to one exact commit. Container images are pinned by digest, the fingerprint that names one exact image. Every outside download is checked against a checksum we recorded in advance.

A person or an AI agent reads every dependency update before it goes in. They compare it with its release notes and with how we use the dependency. They fix anything the update breaks. The update merges only after the full checks pass.

`govulncheck` (the Go project's vulnerability checker) and CodeQL (GitHub's tool that reads source code for security bugs) run on every change we push to any branch, main included. A pull request merges only after CI, run in this repository, has passed on its latest commit. CodeQL scans our Go code and our workflow files ([CI](../.github/workflows/ci.yml)).

OpenSSF Scorecard, a public rating of a project's security practices, runs weekly and publishes its result ([Scorecard](../.github/workflows/scorecard.yml)).

## Build

Only our release workflow, [`release.yml`](../.github/workflows/release.yml), makes a release. Nothing that ships is built on a person's machine.

Every build job runs on a fresh GitHub-hosted machine (a runner). No build or release job runs on a machine of ours. No build job holds a stored secret, such as a password or key. No build job shares a machine with a job that signs or publishes ([release.yml](../.github/workflows/release.yml)).

Each release is built twice and compared. CI builds the images first, and those are the images we test. The release workflow builds them again from the same commit. Then a job that cannot reach the release key, the key that signs our releases, checks that the two builds match bit for bit. This happens before anything is signed or published.

The production and `-fips` images each hold three packages: our program, a few base system files and time zone data. The `-fips` image is the build with FIPS 140-3 validated cryptography (see the FIPS section below). [apko](https://github.com/chainguard-dev/apko), a tool that builds container images from packages, builds them from nothing, without starting from another image. There is no shell and no package manager ([apko.yaml](../build/apko.yaml), [apko-fips.yaml](../build/apko-fips.yaml)).

Neither image carries a CA certificate bundle, the list of public certificates a program uses to trust outside servers. So the server cannot open a verified TLS connection to any outside server. It makes no such connection. It serves HTTPS only with the certificate and key you give it ([SECURITY.md](../SECURITY.md#data-handling)).

The package build and the image assembly each run with the network cut off. They use only pinned inputs. The packages come from our own package archive and are checked against hashes we recorded. The Go toolchain (the compiler) is pinned to one version. Lock files list every package by exact version and hash ([build-apk.sh](../bin/build-apk.sh), [assemble-image.sh](../bin/assemble-image.sh)).

Each package builds in a sandbox. We build packages with melange, a package build tool. It builds each one inside a bubblewrap sandbox, an isolated space on the build machine, with the network cut off. Witness, a tool that records what each build step read and produced, records the build from outside the sandbox. In every release build, test builds run in that same sandbox and try to break out. They try to read or change Witness's record, read a folder of keys, find the build machine's access token, or reach the network. If any attempt gets through, the build stops ([build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh), [release.yml](../.github/workflows/release.yml)).

Build tools are downloaded at an exact version and checked against a checksum before they run. The build uses the Go version named in `go.mod`, our Go project file, and refuses to download another.

The image we built and tested is the image we publish. The release copies it by its digest from our private registry, the image store customers cannot pull from. We then check that the published image's digest matches the tested one.

The build records are signed by a job that builds nothing. Each build step of the release uses [Witness](https://github.com/in-toto/witness) to record its commit, and the digests of its inputs and outputs. These records cover the packages of each chip (amd64 and arm64), the images, and the govulncheck scan. The release's signing job runs none of the build's code. It checks each record against the files it received, then signs the record with the release key ([release.yml](../.github/workflows/release.yml), [verify-release.md](verify-release.md)).

## FIPS

FIPS 140-3 is the US government standard for cryptographic modules. The `-fips` image uses Go's FIPS 140-3 validated cryptographic module ([FIPS](fips.md)).

On every push to every branch, the whole test suite runs in Go's `fips140=only` mode, on both chips, amd64 and arm64. In that mode, any cryptography outside the module fails ([CI](../.github/workflows/ci.yml)).

The `-fips` image rejects a weak TLS 1.2 connection: one that does not use the Extended Master Secret extension, which FIPS requires for TLS 1.2. CI checks this on the amd64 images of every release before it ships ([check-fips.sh](../bin/check-fips.sh)).

A lint rule (an automatic check of our code) rejects outside cryptographic packages such as `golang.org/x/crypto` ([`.golangci.yml`](../.golangci.yml)).

What the two checks do not prove: the test run refuses unapproved cryptography only in the code our tests run. The lint rule sees which packages we import, not how we use them. Together they catch mistakes, but they do not prove that no unapproved cryptography remains.

## Scanning

Vulnerability scanners block changes and releases. A scanner's finding is a known vulnerability it found in a package. We judge each finding against the VEX statements we publish. A VEX statement says whether one vulnerability affects our image, and why. [scanning.md](scanning.md) lists which scanners run at each point ([scanner list](../.github/policy/scanners.json)).

On every change we push to any branch except main, our [CI workflow](../.github/workflows/ci.yml) builds both images we ship, production and `-fips`, for both chips. Main is left out because a change reaches main only after its images were built and scanned on the branch it came from. CI uses the same build code as a release. It scans the images with Grype and OSV-Scanner, two open-source vulnerability scanners. OSV-Scanner also checks the Go libraries our code uses. A finding of any severity stops the build, so the change cannot merge, unless we have published a VEX statement for it. If the scans pass, we store the images, unsigned, in our private registry. Nothing from this step is released to customers.

Before a release is signed, our [release workflow](../.github/workflows/release.yml) scans the exact images it built with three more scanners: Amazon Inspector, Docker Scout and Google Artifact Analysis. Google Artifact Analysis scans only the amd64 images, in this scan and in the daily scan below. The release is not signed if a scanner could not run, or if it found something our VEX statements do not cover ([scanning.md](scanning.md#proof-that-we-ran-every-scanner)).

Every day, all five scanners (Grype, OSV-Scanner, Amazon Inspector, Docker Scout and Google Artifact Analysis) scan the images of our latest release again. We check each finding against our code. The fix, or a VEX statement that says why our image is not affected, ships in a patch release, a release that only fixes bugs or vulnerabilities ([how we scan our images](scanning.md)).

The only way we set a finding aside is a public VEX statement that gives the reason, published with each release ([`.vex/`](../.vex/), [using our VEX](using-our-vex.md)).

## Release

One release key, held in AWS KMS (Amazon's key storage service), signs every image and package. It also signs the build records, the provenance, the SBOMs, the lock files, and the checksum lists that cover the download archives and our VEX files. Every one of these signatures has an entry in Rekor, a public log of signatures. We never sign with short-lived keyless certificates. Only one job can use the key: the job that signs and publishes the release. The build jobs and the scan job cannot. A separate root key, kept offline, signs the key manifest, the file that names the release key. That signature has no Rekor entry. [verify-release.md](verify-release.md) says which check proves each file.

Release tags are signed, and a repository rule stops anyone moving or deleting a published tag ([the repository's rules](https://github.com/fosterstack/cache/rules)).

Each release carries build provenance (a signed record of the commit and the CI run that built it) and an SBOM (software bill of materials, the list of what is in an image) for each image. They are among the files on the release's page under [Releases](https://github.com/fosterstack/cache/releases).

Our VEX file, `fosterstack-cache.openvex.json`, ships with each release on the same page. [Using our VEX statements](using-our-vex.md) shows how to load it into your scanner.

Before the publishing job is given any credential for the image registries, it checks the signed records in order: the build records, the govulncheck record and the provenance. After publishing, it reads each image back from both registries and checks that its digest matches ([release.yml](../.github/workflows/release.yml)).

Before a minor or major release, the production image that will ship runs our tests on an amd64 machine, using the cache the way our customers do: with Gradle, with Maven and on Kubernetes. A test also shows that the server makes no outbound connections ([promote.yml](../.github/workflows/promote.yml)). A patch release gets the tests CI runs on every change. The release then checks that it ships the tested images.

One generated page lists each of our requirements, the conditions that show it is met, and the tests that prove them. CI fails when that page is out of date, so it always matches the code ([traceability.md](quality/traceability.md)).

## Runtime

The server sends nothing anywhere: no telemetry. To show it, before each minor or major release a test runs the amd64 production image with all outbound traffic blocked. It traces the server's system calls from its first instruction ([acceptance-egress.sh](../bin/acceptance-egress.sh)).

There is no request log. The only per-request logging is on failure, and it never carries a request body, a credential or a client address ([SECURITY.md](../SECURITY.md#data-handling)).

## How this lines up with the standards

We read these documents and built the release with them in mind. The table quotes
each section, says what we do, and links to where it happens. We followed each section
where it applies. This is not a claim that we are compliant with, or certified
against, any of them.

| Standard and section | What it says | What we do | Where |
| --- | --- | --- | --- |
| [SLSA v1.2 Build L3, Isolated](https://slsa.dev/spec/v1.2/build-requirements#isolated) | "an ephemeral build environment MUST be provisioned for each build" | Each build job runs on its own fresh GitHub-hosted virtual machine, which is destroyed when the job ends. | [release.yml](../.github/workflows/release.yml) |
| SLSA v1.2 Build L3, Isolated | "It MUST NOT be possible for a build to access any secrets of the build platform, such as the provenance signing key" | Build jobs hold no stored secret and no identity token. Each package also builds inside a bubblewrap sandbox. In every release build, a test recipe tries to break out of it: to read Witness's record, a folder of keys or the build machine's access token, or to reach the network. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh) |
| [SLSA v1.2 Build L3, Provenance is Unforgeable](https://slsa.dev/spec/v1.2/build-requirements#provenance-unforgeable) | "Such secret material MUST NOT be accessible to the environment running the user-defined build steps." | The release key stays in AWS KMS. Only the signing job can ask KMS to sign with it; no build job can. | [release.yml](../.github/workflows/release.yml) |
| [NIST SP 800-204D](https://doi.org/10.6028/NIST.SP.800-204D) 5.1.1, Secure Build | "the use of a secure isolated platform for performing the build" | Isolated virtual machines, plus the sandbox above. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 5.1.1, Secure Build | "a process with a higher level of trust or isolation than the build itself" | Witness records each build step. The signing stage, which builds nothing, checks those records and signs them. | [witnessed-local.sh](../bin/witnessed-local.sh), [chain-verify.py](../bin/chain-verify.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 4.2, Entities That Need Trust in CI/CD Pipelines | "The inputs and outputs of each build step should be verified to ensure that the correct steps have been executed by the expected component or entity." | Before the signing stage signs a stage's record, it checks the record against the files the record names. Every record is checked again before anything is published. | [release-verify.sh](../bin/release-verify.sh), [chain-verify.py](../bin/chain-verify.py) |
| [NIST SP 800-204C](https://doi.org/10.6028/NIST.SP.800-204C) 4.6, Securing the CI/CD Pipeline | "signing the release artifact during each required CI/CD stage" | Each build step of the release records what it made or checked: the packages of each chip, the images, and the govulncheck scan. The signing job checks each record against the files it names and signs it with the release key. | [release.yml](../.github/workflows/release.yml) |
| [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) SC-39, Process Isolation | "Maintain a separate execution domain for each executing system process." | One virtual machine per job, and one sandbox per package build. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) |
| NIST SP 800-53 Rev. 5 SA-15, Development Process, Standards, and Tools | "Require the developer of the system, system component, or system service to follow a documented development process" | The release process is written down here and in the [verify guide](verify-release.md). Tests check that the release workflow signs its provenance only in the signing job. | [verify-release.md](verify-release.md), [chain-sign-wiring-test.sh](../bin/chain-sign-wiring-test.sh) |
| NIST SP 800-53 Rev. 5 SI-7, Software, Firmware, and Information Integrity (and SI-7(1), Integrity Checks) | "Employ integrity verification tools to detect unauthorized changes to the following software, firmware, and information" | Before images and packages are signed or published, they are checked against the digests the build stage recorded. After publishing, the published digests are read back and checked. | [release-publish.sh](../bin/release-publish.sh), [release-verify.sh](../bin/release-verify.sh) |
| NIST SP 800-53 Rev. 5 SC-12, Cryptographic Key Establishment and Management | "Establish and manage cryptographic keys when cryptography is employed within the system" | One release key, held in AWS KMS. Our workflows reach it only through short-lived sign-ins (federation), never through a stored credential. | [release.yml](../.github/workflows/release.yml), [tag-sign-kms.sh](../bin/tag-sign-kms.sh) |
| NIST SP 800-53 Rev. 5 SC-13, Cryptographic Protection | "Implement the following types of cryptography required for each specified cryptographic use" | The `-fips` image uses Go's FIPS 140-3 module. CI checks that the amd64 images of every release start in that mode. | [melange-fips.yaml](../build/melange-fips.yaml), [check-fips.sh](../bin/check-fips.sh) |
| [Executive Order 14028](https://www.federalregister.gov/documents/2021/05/17/2021-10460/improving-the-nations-cybersecurity) section 4(e)(i)(A) | "using administratively separate build environments" | Building, scanning and signing run in separate jobs. One job signs and publishes, and no build job shares a machine with it. | [release.yml](../.github/workflows/release.yml) |
| [NIST SSDF SP 800-218](https://doi.org/10.6028/NIST.SP.800-218) PO.5.1 | "Separate and protect each environment involved in software development." | Each job holds only what its own work needs; the credentials a stage needs exist only in that stage. | [release.yml](../.github/workflows/release.yml) |
| NIST SP 800-218 PO.5.2 | "Secure and harden development endpoints (i.e., endpoints for software designers, developers, testers, builders, etc.) to perform development-related tasks using a risk-based approach." | The machines that build get the least access their work needs: no workflow permissions unless a job asks for them, no credential left saved after the code is checked out, and the network cut off while each package builds. | [release.yml](../.github/workflows/release.yml), [build-apk.sh](../bin/build-apk.sh) |
| NIST SP 800-218 PS.2.1 | "Make software integrity verification information available to software acquirers." | Each release carries signed checksums and signatures, each with its Rekor entry, and the verify guide shows how to check them with the public key. | [release-signatures.sh](../bin/release-signatures.sh), [release-assets.sh](../bin/release-assets.sh), [verify-release.md](verify-release.md) |
| NIST SP 800-218 PS.3.2 | "Collect, safeguard, maintain, and share provenance data for all components of each software release" | Each release carries build provenance signed with the release key, and a software bill of materials for each image. | [release.yml](../.github/workflows/release.yml), [assemble-image.sh](../bin/assemble-image.sh) |
| NIST SP 800-218 PW.4.4 | "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." | When an image is built, each package that goes into it is checked against a checksum we recorded for it in advance. Every day we scan the images of our current release for known vulnerabilities. | [assemble-image.sh](../bin/assemble-image.sh), [scanning.md](scanning.md) |
| NIST SP 800-218 PW.7.2 | "Perform the code review and/or code analysis based on the organization’s secure coding standards, and record and triage all discovered issues and recommended remediations in the development team’s workflow or issue tracking system." | CodeQL is GitHub's tool that reads source code to find security bugs. It analyses our Go code and our GitHub Actions workflow files. Every change is analysed this way before it is merged. Each problem CodeQL finds is saved as an alert on this repository's Security and quality tab on GitHub. That list is not public. GitHub shows it only to the people who look after this repository. | [ci.yml](../.github/workflows/ci.yml) |
| NIST SP 800-218 RV.1.1 | "Gather information from software acquirers, users, and public sources on potential vulnerabilities in the software and third-party components that the software uses, and investigate all credible reports." | Every day the images of our current release are scanned against public vulnerability data. Anyone can report a problem to us privately through GitHub. | [scanning.md](scanning.md), [SECURITY.md](../SECURITY.md#reporting-a-vulnerability) |
| [FedRAMP 20x KSI-SVC-05](https://github.com/FedRAMP/docs-alpha/blob/main/FRMR.KSI.key-security-indicators.json), Resource Integrity (release 25.12A) | "Use cryptographic methods to validate the integrity of machine-based information resources." | Signed images, packages, records and provenance, and the digest checks above. | [release-verify.sh](../bin/release-verify.sh), [release-publish.sh](../bin/release-publish.sh) |

### What we do not claim

- Per-build hardware separation (SC-39(1), "Implement hardware separation mechanisms to facilitate process isolation.") is not something GitHub-hosted runners let us show.
- The release pipeline's own signing tools are not claimed to be FIPS-validated.
