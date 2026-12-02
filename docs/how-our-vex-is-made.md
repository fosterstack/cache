# How our VEX statements are made

Every statement in [`.vex/`](../.vex/) comes out of one daily workflow, the [daily CVE auditor](../.github/workflows/auditor.yml). This page says what it does, what it can and cannot decide, and where you can watch it. Every change it makes is a pull request you can read, and no model closes a finding on its own say-so.

## What starts it

1. At 07:41 UTC the [daily rescan](../.github/workflows/main-candidate-rescan.yml) builds the image `main` would ship, in the production and `-fips` variants. Grype, Docker Scout and Amazon Inspector scan all four images (both variants, both chip architectures). Google Artifact Analysis scans the two variants on `linux/amd64`. A scanner that did not run is recorded as "did not run", never as clean.
2. At 08:23 UTC the auditor takes that rescan's results, whatever its outcome. A red rescan is the day that most needs judging. It also fetches the CISA Known Exploited Vulnerabilities (KEV) list, and scans the Go source of the commit the image was built from with `govulncheck`, which reports whether vulnerable code is actually called.

Maintainers can also start the auditor by hand.

## How each finding is judged

The auditor tries the checks that need no model first:

- A finding already recorded as a known scanner mistake is closed from that record.
- A Go module that `govulncheck` shows is imported but never called is closed as not reachable.
- A fix in a Go module we build becomes a bump pull request, not a statement. A fix that needs a new base image waits for Dependabot's base image update.
- A real vulnerability with no upstream fix gets an `affected` statement, covered below.

A finding that only one scanner reports is treated as suspect, never closed just because it is unique. It is judged against the shipped bytes: the image's package database, binary build information and file contents.

- If the scanner's recorded behaviour already explains why it reports such findings alone, one AI audit decides.
- Otherwise two AI audits decide, from two different providers: one through Anthropic's SDK, one through OpenAI's. The finding counts as real only if both say so and each quotes evidence found in the image. An audit that errors or quotes nothing counts as "no evidence".
- If they disagree, they debate for up to three more rounds, stopping as soon as they agree. No agreement after round four means "false by default".
- Each debate is recorded. It is scored only when the real answer arrives (another scanner reports it, an advisory names a package we ship, or a fix ships): +1 for the side that was right, -2 for a side that convinced the other of a wrong answer.

Model names are not in the repository. They are held as secrets of a protected environment, and the model calls use short-lived GitHub identity tokens, not stored keys.

## What comes out

| Result | What is written |
|---|---|
| Not present, or never called | A `not_affected` statement with the justification `component_not_present` or `vulnerable_code_not_in_execute_path`, and the evidence in its `impact_statement`. |
| False by default | A log entry only. No public statement, because there is no evidence to publish. |
| Real, with no fix upstream | An `affected` statement with an action and a target date, valid for 30 days. If there is still no fix when it expires, the statement is removed and the finding is judged again from scratch. |
| Real, fix available in a Go module | A pull request with the bump. |
| A major-version bump | A draft pull request and an issue, held for a person. |

A real, reachable finding with no fix is held to a higher bar if it is **Critical**, is on the **CISA KEV** list, or is otherwise known to be exploited. The statement is still written, so CI stays green, and a maintainer is also assigned an issue to knowingly accept the risk. If the KEV list cannot be read, the finding is treated as above the bar.

A maintainer is notified in only five cases: a reachable, unfixed finding above that bar; a finding the models could not settle; the same finding unsettled for five runs in a row; a FIPS module selection failure; and a product behaviour change under a bump. Each arrives as one issue that later runs update, never a duplicate.

Nothing decides alone: the auditor never pushes to `main`, tags a release or posts publicly. It can only open pull requests and issues, and the model's standing instructions are never merged automatically.

## How a statement reaches a release

1. The auditor opens a pull request from an `auditor/` branch, as a GitHub App with no bypass of the branch rules. The change is `.vex/fosterstack-cache.openvex.json`, plus the records that go with it.
2. The pull request is a draft for a person to review, unless the maintainers have turned auto-merge on. Even then it merges only after all required checks pass.
3. Once merged, the statement is in `.vex/` and ships with the next release, with the Inspector and CSAF files generated from it. See [Using our VEX files in your scanner](scanning.md#using-our-vex-files-in-your-scanner).

The daily run is a dry run unless the maintainers have switched the schedule to live: it judges everything and writes its report, but opens no pull requests or issues.

## Where you can see it

- **Workflow runs.** [Daily main-candidate rescan](../.github/workflows/main-candidate-rescan.yml) and [Daily CVE auditor](../.github/workflows/auditor.yml) in the Actions tab. The auditor's report is in each run's summary, and the full trail is the `auditor-run` artifact.
- **Statement IDs.** Each statement is `https://fosterstack.com/vex/cache/openvex#stmt-<vulnerability id in lower case>`. A statement for a narrower scope adds `~` and a 16-character hash.
- **Pull requests and issues.** Everything the auditor opens has a title starting `auditor:`. Findings that two or more of the four rescan scanners report are tracked in the issue "Daily scanner panel: findings on main".
