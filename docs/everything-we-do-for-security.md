# Everything we do for security

This page lists what runs on the FosterStack Cache repository to keep what you
run safe, one line each, with a link to the file that does it. [SECURITY.md](../SECURITY.md)
is the short policy: what we promise and how to report a vulnerability.

## Source and dependencies

- **Signed commits.** The `main` branch accepts only signed commits, under a
  repository ruleset ([the repository's rules](https://github.com/fosterstack/cache/rules)).
- **Forks run without secrets.** CI runs only on `push`, never `pull_request_target`.
  A fork's push runs in the fork, so its code never sees our secrets ([CI](../.github/workflows/ci.yml)).
- **Everything we use is pinned.** Every action in every workflow is named by full
  commit digest, container images by image digest, and outside downloads by checksum.
- **Updates are read first.** Every dependency update is read against its release notes and
  our usage and fixed up by a person or an agent before it merges, after the full checks
  pass.
- **Code scanning.** `govulncheck` and CodeQL run on every push to every branch,
  so every pull request is scanned too. CodeQL scans our Go code and our workflow
  files ([CI](../.github/workflows/ci.yml)).
- **Public score.** OpenSSF Scorecard runs weekly ([Scorecard](../.github/workflows/scorecard.yml)).

## Build

- **Built in CI only.** [`release.yml`](../.github/workflows/release.yml)
  is the only way a release is made; nothing that ships is built on a person's
  machine.
- **Every build job runs on a fresh GitHub-hosted runner.** No build or release job runs on a machine of ours; no build job holds a stored secret or shares a machine with a job that signs or publishes ([release.yml](../.github/workflows/release.yml)).
- **Built twice, compared.** A second set of jobs rebuilds the packages and images
  from the same commit, and a job that holds no secret compares the two sets of
  packages before anything is published.
- **Three packages per image, no base image.** The production and `-fips` images each hold three packages (our binary, our base layout and time zone data), built from scratch with [apko](https://github.com/chainguard-dev/apko). There is no shell and no package manager ([apko.yaml](../build/apko.yaml), [apko-fips.yaml](../build/apko-fips.yaml)).
- **No CA certificate bundle.** Neither image carries one, so the server cannot open a verified TLS connection to any outside server. It makes none, and serves HTTPS only from the certificate and key you give it ([SECURITY.md](../SECURITY.md#data-handling)).
- **Package and image builds run with no network.** The package build and the image assembly each run with the network cut off, from pinned inputs only: our archive checked against recorded hashes, a pinned Go toolchain and lock files ([build-apk.sh](../bin/build-apk.sh), [assemble-image.sh](../bin/assemble-image.sh)).
- **Each package builds in a sandbox.** melange builds every package inside a bubblewrap sandbox with the network cut off, and Witness records the build from outside it. In every release build, test recipes run in that same sandbox and try to read or change Witness's record, read a key folder, look for the runner's token in their environment, or reach the network; if any attempt gets through, the build stops ([build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh), [release.yml](../.github/workflows/release.yml)).
- **Pinned base packages and tools.** Image packages come from our own archive,
  named by digest and checked against recorded hashes. Build tools are downloaded at
  an exact version and checked against a checksum before they run.
- **Pinned Go toolchain.** The build uses the Go version in `go.mod` and refuses to
  download another.
- **Promoted by digest.** The image that was built and tested is the image that is
  published; it is never rebuilt, and the published digest is checked against the
  tested one.
- **Build records, signed by a stage that builds nothing.** Every build and check step records its commit, inputs and outputs by digest with [Witness](https://github.com/in-toto/witness). The Sign stage runs none of the build's code. It checks each record against the files it received and signs it with the release key ([release.yml](../.github/workflows/release.yml), [verify-release.md](verify-release.md)).

## FIPS

- **A `-fips` image.** It uses Go's FIPS 140-3 validated cryptographic module, and
  the whole test suite runs in `fips140=only` mode on both chips (amd64 and arm64)
  on every push to every branch ([CI](../.github/workflows/ci.yml), [FIPS](fips.md)).
- **`-fips` refuses weak TLS 1.2.** The `-fips` image rejects a TLS 1.2 connection that lacks the Extended Master Secret extension, and every release checks it ([check-fips.sh](../bin/check-fips.sh)).
- **Lint backs it up.** A lint rule rejects third-party cryptographic packages such
  as `golang.org/x/crypto` ([`.golangci.yml`](../.golangci.yml)).
- **What the two checks do not prove.** The test run refuses unapproved cryptography
  only on the paths our tests execute, and the lint rule sees which packages are
  imported, not how they are used, so together they catch mistakes and do not prove
  that no unapproved cryptography remains.

## Scanning

- **Scanners block changes and releases.** A finding is judged against the VEX
  statements we publish. [scanning.md](scanning.md) lists which scanners run at each
  point ([scanner list](../.github/policy/scanners.json)).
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
  Artifact Analysis. Google scans the amd64 images only. The release is not signed
  if a scanner could not run, or if it found something our VEX statements do not
  cover ([scanning.md](scanning.md#proof-that-we-ran-every-scanner)).
- **A daily scan.** Each day Grype scans an image built from our latest code, not
  yet released, and its findings go to the automated audit below. Grype and
  OSV-Scanner scan the images of our latest release again. A finding on our latest
  release opens a public issue in this repository
  ([daily rescan](../.github/workflows/main-candidate-rescan.yml)).
- **An automated audit.** Each day an automated auditor checks every finding on our candidate image against our code and writes our VEX statements ([auditor](../.github/workflows/auditor.yml)); [how our VEX is made](how-our-vex-is-made.md) explains the steps.
- **Known-exploited CVEs count as critical.** Each day, on main's candidate image, a CVE on CISA's Known Exploited Vulnerabilities list is held to the same bar as a Critical one. If the list cannot be downloaded, every unfixed finding is held to that bar ([auditor](../.github/workflows/auditor.yml)).
- **Exceptions are public.** The only way to except a finding is an OpenVEX
  statement with a justification, published with each release ([`.vex/`](../.vex/),
  [using our VEX](using-our-vex.md)).

## Release

- **Signed with one key.** One release key held in AWS KMS signs every image,
  package, record and release file, and every signature has an entry in the public
  Rekor log. We use no keyless signing. Only the signing jobs can use the key; the
  build jobs and the publishing job cannot ([verify-release.md](verify-release.md)).
- **Release tags are signed and protected.** Release tags are signed, and a repository rule stops anyone moving or deleting a published tag ([the repository's rules](https://github.com/fosterstack/cache/rules)).
- **Signed provenance and an SBOM.** Each release carries build provenance naming
  the commit and CI run, and a software bill of materials for each image.
- **VEX with every release.** `fosterstack-cache.openvex.json` ships with each
  release ([using our VEX statements](using-our-vex.md)).
- **Every stage is verified before anything is published.** Before any registry credential exists, the publishing job verifies the signed record of every earlier stage, in order. After publishing, it pulls the published images anonymously and checks their digests ([release.yml](../.github/workflows/release.yml)).
- **Tested as shipped.** The archives and images that will ship run the customer
  scenarios first: Gradle, Maven, Kubernetes and a check that the server makes no
  outbound connections ([check job](../.github/workflows/release.yml)).
- **Our promises, mapped to tests.** Each requirement, its acceptance criteria and the tests that prove them are listed in one generated page, and CI fails when that page is out of date ([traceability.md](quality/traceability.md)).

## Runtime

- **No telemetry.** The server sends nothing anywhere, and the release test traces
  the server from its first instruction with outbound traffic denied to show it.
- **No request log.** The only per-request logging is on failure, and it never
  carries a body, a credential or a client address
  ([SECURITY.md](../SECURITY.md#data-handling)).

## How this lines up with the standards

We read these documents and built the release against them. The table gives the
wording of each section, what we do, and where in the code. "Designed against" means
we followed the section where it applies. It is not a claim that we are compliant
with, or certified against, any of them.

| Standard and section | What it says | What we do | Where |
| --- | --- | --- | --- |
| [SLSA v1.2 Build L3, Isolated](https://slsa.dev/spec/v1.2/build-requirements#isolated) | "an ephemeral build environment MUST be provisioned for each build" | Each build job runs on its own fresh GitHub-hosted virtual machine, which is destroyed when the job ends. | [release.yml](../.github/workflows/release.yml) |
| SLSA v1.2 Build L3, Isolated | "It MUST NOT be possible for a build to access any secrets of the build platform, such as the provenance signing key" | Build jobs hold no stored secret and no identity token. Each package also builds inside a bubblewrap sandbox, and a wall probe in every release build checks that a recipe cannot read Witness's record, a key folder or the runner's token, or reach the network. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py), [chain-sandbox-probe.sh](../bin/chain-sandbox-probe.sh) |
| [SLSA v1.2 Build L3, Provenance is Unforgeable](https://slsa.dev/spec/v1.2/build-requirements#provenance-unforgeable) | "Such secret material MUST NOT be accessible to the environment running the user-defined build steps." | The release key stays in AWS KMS. Only the signing jobs can ask KMS to sign with it; no build job can. | [release.yml](../.github/workflows/release.yml) |
| [NIST SP 800-204D](https://doi.org/10.6028/NIST.SP.800-204D) 5.1.1, Secure Build | "the use of a secure isolated platform for performing the build" | Isolated virtual machines, plus the sandbox above. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 5.1.1, Secure Build | "a process with a higher level of trust or isolation than the build itself" | Witness records each build step; the Sign stage, which builds nothing, checks the records and signs them. | [witnessed-local.sh](../bin/witnessed-local.sh), [chain-verify.py](../bin/chain-verify.py) | <!-- pinned: upstream -->
| NIST SP 800-204D 4.2, Entities That Need Trust in CI/CD Pipelines | "The inputs and outputs of each build step should be verified to ensure that the correct steps have been executed by the expected component or entity." | Each stage's record is checked against the files it names before the Sign stage signs it, and every record is checked again before anything is published. | [release-verify.sh](../bin/release-verify.sh), [chain-verify.py](../bin/chain-verify.py) |
| [NIST SP 800-204C](https://doi.org/10.6028/NIST.SP.800-204C) 4.6, Securing the CI/CD Pipeline | "signing the release artifact during each required CI/CD stage" | The records of Build, Rebuild and Check are each signed by their own signing job. | [release.yml](../.github/workflows/release.yml) |
| [NIST SP 800-53 Rev. 5](https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final) SC-39, Process Isolation | "Maintain a separate execution domain for each executing system process." | One virtual machine per job, and one sandbox per package build. | [release.yml](../.github/workflows/release.yml), [build-apk-helper.py](../bin/build-apk-helper.py) |
| NIST SP 800-53 Rev. 5 SA-15, Development Process, Standards, and Tools | "Require the developer of the system, system component, or system service to follow a documented development process" | The release process is written down here and in the release guide, and tests check the workflow's wiring. | [verify-release.md](verify-release.md), [chain-build-wiring-test.sh](../bin/chain-build-wiring-test.sh) |
| NIST SP 800-53 Rev. 5 SI-7, Software, Firmware, and Information Integrity (and SI-7(1), Integrity Checks) | "Employ integrity verification tools to detect unauthorized changes to the following software, firmware, and information" | Images and packages are checked against the digests Build attested before they are signed or published, and the published digests are read back. | [release-publish.sh](../bin/release-publish.sh), [release-verify.sh](../bin/release-verify.sh) |
| NIST SP 800-53 Rev. 5 SC-12, Cryptographic Key Establishment and Management | "Establish and manage cryptographic keys when cryptography is employed within the system" | One release key, held in AWS KMS and reached through short-lived federation, never a stored credential. | [release.yml](../.github/workflows/release.yml), [tag-sign-kms.sh](../bin/tag-sign-kms.sh) |
| NIST SP 800-53 Rev. 5 SC-13, Cryptographic Protection | "Implement the following types of cryptography required for each specified cryptographic use" | The `-fips` image uses Go's FIPS 140-3 module, and every release checks it starts in that mode. | [melange-fips.yaml](../build/melange-fips.yaml), [check-fips.sh](../bin/check-fips.sh) |
| [Executive Order 14028](https://www.federalregister.gov/documents/2021/05/17/2021-10460/improving-the-nations-cybersecurity) section 4(e)(i)(A) | "using administratively separate build environments" | Building, signing, checking and publishing are separate jobs, and the build jobs share no machine with the jobs that sign or publish. | [release.yml](../.github/workflows/release.yml) |
| [NIST SSDF SP 800-218](https://doi.org/10.6028/NIST.SP.800-218) PO.5.1 | "Separate and protect each environment involved in software development." | Each job holds only what its own work needs; the credentials a stage needs exist only in that stage. | [release.yml](../.github/workflows/release.yml) |
| NIST SP 800-218 PO.5.2 | "Secure and harden development endpoints (i.e., endpoints for software designers, developers, testers, builders, etc.) to perform development-related tasks using a risk-based approach." | The machines that build get the least access their work needs: no workflow permissions unless a job asks for them, no saved checkout credential, and each package builds with the network cut. | [release.yml](../.github/workflows/release.yml#L49), [release.yml](../.github/workflows/release.yml#L81), [build-apk-helper.py](../bin/build-apk-helper.py#L136) |
| NIST SP 800-218 PS.2.1 | "Make software integrity verification information available to software acquirers." | Each release carries signed checksums and signatures, each with its Rekor entry, and the verify guide shows how to check them with the public key. | [release-signatures.sh](../bin/release-signatures.sh#L41), [release-assets.sh](../bin/release-assets.sh#L21), [verify-release.md](verify-release.md) |
| NIST SP 800-218 PS.3.2 | "Collect, safeguard, maintain, and share provenance data for all components of each software release" | Each release carries build provenance signed with the release key, and a software bill of materials for each image. | [release.yml](../.github/workflows/release.yml#L612), [assemble-image.sh](../bin/assemble-image.sh#L195) |
| NIST SP 800-218 PW.4.4 | "Verify that acquired commercial, open-source, and all other third-party software components comply with the requirements, as defined by the organization, throughout their life cycles." | When an image is built, each package that goes into it is checked against a checksum we recorded for it in advance. Every day we scan the images of our current release, and an image built from our latest code, for known vulnerabilities. Grype and OSV-Scanner check the images of our current release, and a finding from either one opens a public issue in this repository's GitHub issue list. Grype checks the image built from our latest, not yet released code. | [assemble-image.sh](../bin/assemble-image.sh#L110), [daily rescan](../.github/workflows/main-candidate-rescan.yml#L13) |
| NIST SP 800-218 PW.7.2 | "Perform the code review and/or code analysis based on the organization’s secure coding standards, and record and triage all discovered issues and recommended remediations in the development team’s workflow or issue tracking system." | CodeQL is GitHub's tool that reads source code to find security bugs. It analyses our Go code and our GitHub Actions workflow files. Every change is analysed this way before it is merged. Each problem CodeQL finds is saved as an alert on this repository's Security and quality tab on GitHub. That list is not public. GitHub shows it only to the people who look after this repository. | [ci.yml](../.github/workflows/ci.yml#L255) |
| NIST SP 800-218 RV.1.1 | "Gather information from software acquirers, users, and public sources on potential vulnerabilities in the software and third-party components that the software uses, and investigate all credible reports." | Every day an image built from our latest code and the images of our current release are scanned against public vulnerability data, and anyone can report a problem privately through GitHub. | [daily rescan](../.github/workflows/main-candidate-rescan.yml#L13), [SECURITY.md](../SECURITY.md#L5) |
| [FedRAMP 20x KSI-SVC-05](https://github.com/FedRAMP/docs-alpha/blob/main/FRMR.KSI.key-security-indicators.json), Resource Integrity (release 25.12A) | "Use cryptographic methods to validate the integrity of machine-based information resources." | Signed images, packages, records and provenance, and the digest checks above. | [release-verify.sh](../bin/release-verify.sh), [release-publish.sh](../bin/release-publish.sh) |
| [CISA's notice of Binding Operational Directive 26-04](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/41b445a) | "Known exploited vulnerabilities are a frequent attack vector for cyber threat actors" | A CVE on CISA's Known Exploited Vulnerabilities list is held to the same bar as a Critical one, and if the list cannot be downloaded every unfixed finding is held to that bar. | [auditor.yml](../.github/workflows/auditor.yml) |

### What we do not claim

- Per-build hardware separation (SC-39(1), "Implement hardware separation mechanisms to facilitate process isolation.") is not something GitHub-hosted runners let us show.
- The release pipeline's own signing tools are not claimed to be FIPS-validated.
