# How our VEX statements are made

A VEX statement is a short record we publish about one known vulnerability: whether it affects the FosterStack Cache container image, and why. Many vulnerability scanners can read these statements. Yours can then stop reporting a vulnerability we have shown does not affect you. All our statements are in [`.vex/`](../.vex/). This page explains where each statement comes from and how it reaches you.

## Every day we scan our latest release

Once a day we scan the images of our latest release, the same images you pull for that release. We scan the latest release only.

The scan finds each image by its digest, the `sha256:` value that names one exact build of an image. It takes the digests from the release's own list of images, so it scans exactly what the release published.

We build two variants of the image: production, and `-fips`, which uses a FIPS 140-3 validated Go cryptographic module. FIPS 140-3 is the US government's standard for cryptographic modules ([details](fips.md)). Each variant is built for two chip architectures, amd64 and arm64. Grype, OSV-Scanner, Docker Scout and Amazon Inspector scan all four images. Google Artifact Analysis scans the two amd64 images.

If a scanner could not run, we record that it did not run. We never count it as a clean result.

## How we decide each finding

AI models review each finding the scanners report and decide what it means for our image. We then make the change that decision calls for, a fix or a VEX statement, in a pull request to this repository. Like every change here, that pull request merges only after reviewers approve it and our automated tests and scans pass. Nothing a model decides reaches a release without that.

A finding ends in one of these ways:

| What the finding is | What we do |
|---|---|
| A real vulnerability, with a fix we can take by updating a dependency | We ship the fix in a patch release. |
| Not a problem for our image: the vulnerable component is not in it | We publish a `not_affected` statement with the justification `component_not_present`. |
| Not a problem for our image: the component is there, but our product never runs the vulnerable code | We publish a `not_affected` statement with the justification `vulnerable_code_not_in_execute_path`. |
| A real vulnerability in a package that one of our dependencies brings in, where we can take the fix only after that dependency releases a new version with it | We publish an `affected` statement that says what we are doing about it. |

Find a statement in `.vex/fosterstack-cache.openvex.json` by the vulnerability's ID, such as its CVE number (the public ID of a known vulnerability, like CVE-2024-24790). Each `not_affected` statement gives its evidence in its `impact_statement` field, written so you can check the claim yourself.

## How a statement reaches you

1. We add the statement to `.vex/fosterstack-cache.openvex.json` in a pull request, which merges only after review and passing checks.
2. It ships with our next release. Each release also carries the same statements in two more files made from that one: `fosterstack-cache-<version>.inspector-filters.json` for Amazon Inspector, and `fosterstack-cache-<version>.csaf.json` for Google Artifact Analysis. [Using our VEX files in your scanner](scanning.md#using-our-vex-files-in-your-scanner) shows how to load each one.

## Where you can see it

- **The statements.** [`.vex/fosterstack-cache.openvex.json`](../.vex/fosterstack-cache.openvex.json). Its history in this repository shows the pull request that added or changed each statement.
- **Each release.** The three VEX files are attached to every release. The release's `release-manifest.json` lists each file with its sha256 checksum. The release signs that manifest. Compare the checksum listed there with the one you get from the file you downloaded, for example with `sha256sum`, to check that the file is ours.
