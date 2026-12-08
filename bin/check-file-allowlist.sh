#!/usr/bin/env bash
# Shared allowlist logic for public-repo hygiene, called by both
# .githooks/pre-commit (local, every commit) and
# .github/workflows/ci.yml (CI backstop, catches anything committed
# without the hook installed/enabled). One definition, so the two never
# drift apart. Mirrors the same mechanism in fosterstack/www.
#
# fosterstack/cache is PUBLIC. The specific thing this guards against is
# the private side of the company leaking into it — ops runbooks, sprint
# state, the brief, credential architecture, the owner's real identity —
# which hard_deny forbids but which nothing mechanical was checking on
# this repo until now. Making the repo private later does not undo a push.
#
# Reads file paths, one per line, on stdin. Exits 1 (with the offending
# paths listed) if any path doesn't match an allowed pattern.

set -euo pipefail

ALLOW_PATTERNS=(
  # Go source and module graph — the actual product.
  '^(cmd|internal)/[A-Za-z0-9._/-]+\.go$'
  '^go\.(mod|sum)$'

  # Repo-root documentation and policy.
  '^(README|SECURITY|CONTRIBUTING)\.md$'
  '^LICENSE$'

  # Published documentation, plus the Grafana dashboard operators import.
  '^docs/[A-Za-z0-9._-]+\.md$'
  '^docs/[A-Za-z0-9._-]+\.json$'

  # Build, lint, scan and release configuration.
  '^\.(gitignore|golangci\.yml|grype\.yaml|ko\.yaml)$'

  # CI/CD. Note these are ALSO gated in autoMode soft_deny — the allowlist
  # says a workflow file may live here, not that it may change freely.
  '^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$'
  '^\.github/dependabot\.yml$'
  '^\.github/PULL_REQUEST_TEMPLATE\.md$'
  # Policy lists: the single sources of truth for the required-check set
  # and the scanner set, read by the release
  # workflows.
  '^\.github/policy/[A-Za-z0-9._-]+\.json$'
  '^\.github/policy/allowed_signers$'
  '^\.github/policy/github-web-flow\.gpg$'
  '^\.github/policy/[A-Za-z0-9._-]+\.txt$'

  # VEX statements. Published exception claims — these ship as release
  # assets and are meant to be read by anyone auditing an artifact.
  '^\.vex/[A-Za-z0-9._-]+\.(json|md)$'

  # Requirements traceability (traceability-plan.md §5): the baseline, its
  # schema, the AC-to-evidence mappings, the generated matrix, and the
  # validator/generator tool (a separate Go module so its YAML dependency
  # stays out of the product's go.mod and SBOM). Source and module files
  # only — a compiled binary never belongs in the tree.
  '^requirements/[A-Za-z0-9._-]+\.(yaml|json)$'
  '^requirements/releases/[A-Za-z0-9._-]+\.yaml$'
  '^test-evidence/[A-Za-z0-9._-]+\.yaml$'
  '^test-evidence/vex-scope/[A-Za-z0-9._-]+\.json$'
  # The suite guard (REQ-TEST-001): the guard and its test.
  '^bin/suite-guard(-test)?\.sh$'

  # The runner of one suite of the suites matrix (ci.yml, job suites) and its test.
  '^bin/run-ci-suite(\.py|-test\.sh)$'
  '^bin/(chain-signing-trust|ci-suites-matrix|persona-uat-file|release-workflow-wiring)-test\.sh$'
  '^test-evidence/dependabot-reviewer/[A-Za-z0-9._-]+\.json$'
  '^docs/quality/[A-Za-z0-9._-]+\.md$'
  '^docs/quality/releases/[A-Za-z0-9._-]+\.md$'
  '^tools/requirements/[A-Za-z0-9._-]+\.go$'
  '^tools/requirements/go\.(mod|sum)$'

  # This mechanism itself.
  '^\.githooks/pre-commit$'
  '^bin/check-file-allowlist\.sh$'
  '^bin/check-file-allowlist-test\.sh$'
  '^bin/vex-forms\.py$'
  '^bin/vex-forms-test\.sh$'
  '^bin/vex-index\.py$'
  '^bin/vex-index-test\.sh$'
  '^bin/release-layout\.py$'
  '^bin/fips-image-posture\.py$'
  '^bin/scan-no-workflow-call-test\.sh$'
  '^bin/job-isolation-test\.sh$'
  '^bin/check-version-literals\.sh$'
  '^bin/coverage-gate\.sh$'
  '^bin/check-workflow-permissions\.py$'
  '^bin/rescan-statement\.py$'
  '^bin/rescan-statement-test\.sh$'
  '^bin/analyze-egress-trace\.py$'
  '^bin/analyze-egress-trace-test\.sh$'
  '^bin/install-scanner\.sh$'
  '^bin/install-scanner-test\.sh$'
  '^bin/dependabot-reviewer\.py$'
  '^bin/dependabot-reviewer-version\.sh$'
  '^bin/dependabot-reviewer-test\.sh$'
  '^bin/dependency-lanes-test\.sh$'
  '^bin/dependabot-gone-test\.sh$'
  '^bin/panel\.py$'
  '^bin/scout-selfcheck\.py$'
  '^bin/acceptance-maven-413-test\.sh$'
  '^bin/acceptance-gradle-test\.sh$'
  '^bin/acceptance-k8s-manifests-test\.sh$'
  '^bin/panel-test\.sh$'
  '^bin/persona-uat(-agent|-provider)?\.py$'
  '^bin/persona-uat(-wiring|-agent|-decrypt)?-test\.sh$'
  '^bin/persona-uat-decrypt\.sh$'
  '^bin/persona-uat-recipient\.pem$'
  '^bin/persona-uat-tools\.json$'
  '^bin/persona-uat-requirements\.txt$'
  '^\.github/agent/supply-chain/pin-(inventory|age-check|audit)\.py$'
  '^\.github/supply-chain-exceptions\.json$'
  '^bin/workflow-consolidation-test\.sh$'
  '^bin/agent-credential-wiring-test\.sh$'
  '^bin/pull-request-checks-test\.sh$'
  '^bin/dependabot-reviewer-gather-test\.sh$'
  '^bin/inspector-gate\.py$'
  '^bin/inspector-gate-test\.sh$'
  '^bin/inspector-reuse\.py$'
  '^bin/inspector-reuse-test\.sh$'
  '^bin/vex-guide-test\.sh$'
  '^bin/vex-live-test\.py$'
  '^bin/vex-live-run\.sh$'
  '^bin/vex-live-test-test\.sh$'
  '^bin/grype-scan\.sh$'
  '^bin/vex-both-scanners-test\.sh$'
  '^bin/vex-scope-test\.sh$'
  # The v0.3.0 release chain, Sign boundary (PR 1): the verifier, its tests, the hostile dry-run step and the signer table the
  # tests share; the Sigstore PUBLIC trust material the release policy pins (exact names: a private key never matches); results/
  # holds the dry run's per-attempt rows (.gitkeep only, the rows come from the run)
  '^bin/chain-verify\.py$'
  '^bin/chain_(common|hostile)\.py$'
  '^bin/chain-hostile-step\.sh$'
  '^bin/chain-(verify|hostile|records|sign-wiring|manifest|rekor-key|trust-files|no-keyless-tag)-test\.sh$'
  '^bin/chain-test-signers\.(py|json)$'
  '^\.github/policy/cosign-signing-config\.json$'
  '^\.github/policy/rekor\.pub$'
  '^\.github/policy/fulcio-chain\.pem$'
  '^\.github/policy/release-key-root\.pub$'
  '^\.github/policy/release-key-manifest\.sig$'
  '^test-evidence/witness-real/(build|apk|scanners)-collection\.real\.txt$'
  '^results/\.gitkeep$'
  # The v0.3.0 release chain, Build and Rebuild (PR 2): the Witness wrapper, the per-job stage scripts and their snapshot variants, the version
  # script, the items and archive helpers, and the
  # suites with their two test helpers
  '^bin/witnessed\.sh$'
  '^bin/install-scanner-test-lib\.sh$'
  '^bin/witnessed-local\.sh$'
  '^bin/witness-sign-staged\.sh$'
  '^bin/witness-kms-test\.sh$'
  '^bin/rebuild-records-digests\.sh$'
  '^bin/build-stage-(apk|assemble|rebuild-apk|snapshot-apk|snapshot-rebuild-apk|refuse-mode)\.sh$'
  '^bin/build-(archives|version-check)\.py$'
  '^bin/release-version(-test)?\.sh$'
  '^bin/build-version-check-test\.sh$'
  '^bin/chain_items\.py$'
  '^bin/chain-(sign-wiring|check-scripts)-fixtures\.txt$'
  '^bin/chain-(bind|build-wiring|install-witness|pull-request-checks|rebuild|snapshot)-test\.sh$'
  '^bin/chain-(test-(harness|shape)|known-red)\.py$'
  '^test-evidence/known-red\.json$'
  # The v0.3.0 release chain, Check (PR 3): the check scripts and their two helpers, the shared acceptance suites (and the two helpers of the Kubernetes
  # suite), and the Check suites with their shape judge
  '^bin/loopback-get\.sh$'
  '^bin/loopback-get-test\.sh$'
  '^bin/check-(scan|fips|artifacts|acceptance|guide|phase)\.sh$'
  '^bin/(un)?pack-govulncheck\.sh$'
  '^bin/check-records-digests\.sh$'
  '^bin/check-(guide-plan|osv-db|image-platforms|bind|osv-vex)\.py$'
  '^bin/guide-judge-test\.sh$'
  '^bin/guide_plan_judge\.py$'
  '^bin/acceptance-(gradle|gradle-capped|maven|maven-capped|egress|k8s|serve)\.sh$'
  '^bin/acceptance-k8s-(manifests|smoke)\.py$'
  '^bin/chain-check-(scripts|wiring)-test\.sh$'
  '^bin/chain-check-shape\.py$'
  # Check's source scan of the product module (ruling G, Oct 12): the script, and the committed tool module whose go.sum pins govulncheck (tools/govulncheck).
  '^bin/check-govulncheck\.py$'
  '^tools/govulncheck/go\.(mod|sum)$'
  # The rc-proof marker helper (REQ-CHAIN-001-AC6): the one definition of the chain-file set.
  '^bin/chain-bytes-sha\.py$'
  # The marker-only pull request gate (REQ-CHAIN-001-AC6, slice 4b-6): the script and its suite.
  '^bin/marker-(pr-gate\.py|gate-test\.sh)$'
  # Release (PR 4): the six Witness-step scripts and the post-publish planner, the crane pin test, and the Release wiring and script tests with their judge.
  '^bin/release-(verify|apks|compare|publish|sign|signatures|stage|assets|postverify)\.sh$'
  '^bin/release-(tag-verify|candidate-compare|merge|merge-hotfix)(-test)?\.sh$'
  '^bin/release-merge-fake-gh\.sh$'
  '^VERSION$'
  '^\.github/policy/release_tag_signer$'
  '^bin/release-(postverify|metadata|layout|compare|gate)\.py$'
  '^bin/chain-(install-crane|release-scripts|release-wiring|release-metadata|tag-grammar)-test\.sh$'
  '^bin/chain-release-shape\.py$'
  '^bin/release-sign-verify\.sh$'
  '^bin/release-referrer-verify-test\.sh$'
  # The one Python test left under .github/agent/bin (the Gradle wrapper pins, REQ-SUP-001), and the suites under .github/agent/tests.
  '^\.github/agent/bin/tests/test_pin_plain_forms\.py$'
  '^\.github/agent/tests/[A-Za-z0-9._-]+\.(sh|py)$'
  # REQ-SUP-001: recorded publisher signatures (public Sigstore data: certificates, signatures, log entries) for the pin-age tests; JSON files in this one folder.
  '^\.github/agent/tests/fixtures/image-publishers/[A-Za-z0-9._-]+\.json$'
  # the hash-pinned, test-only requirements (PyYAML for the pin tests)
  '^\.github/agent/test-requirements\.txt$'
  # pip itself, pinned and hash-checked for CI (REQ-SUP-001-AC13); one requirement, bumped by the pip
  # ecosystem in dependabot.yml.
  '^\.github/agent/pip-requirements\.txt$'

  # Test inputs under .github/agent/fixtures: recorded advisory JSON, and the vendored pure-Python PyYAML (with its LICENSE),
  # the test-owned YAML reader; the tiny Go modules that produced the real govulncheck fixtures.
  '^\.github/agent/fixtures/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.json$'
  '^\.github/agent/fixtures/testlib/pyyaml/[A-Za-z0-9._-]+\.py$'
  '^\.github/agent/fixtures/testlib/pyyaml/LICENSE$'
  # The fixture modules are stored ENTIRELY as .fixture files — go.mod.fixture / go.sum.fixture
  # AND the sources as *.go.fixture — and materialized into a throwaway temp module at test time
  # (.github/agent/tests/govulncheck-fixtures-test.sh). Storing go.mod/go.sum would re-index the deliberate
  # vulnerable pin (golang.org/x/text v0.3.0) in the dependency graph; storing a plain *.go with
  # no manifest would fold these package-main sources into the parent module and break
  # `go ./...` / gosec. So a plain go.mod / go.sum / *.go here is intentionally NOT allowed.
  '^\.github/agent/fixtures/govulncheck/src/[A-Za-z0-9._-]+/(go\.(mod|sum)|[A-Za-z0-9._-]+\.go)\.fixture$'

  # The vendored dependency tree (REQ-VEND-001): names only. Every directory component starts with a letter, digit, _, +, ~ or @ (no dot
  # directory, no .github, no .git); only the FINAL component may start with one dot (a dot file go mod vendor itself produces, such as
  # .gitignore). A name is judged here and the CONTENT is judged by bin/vendor-check.sh, which the required `vendor` job in ci.yml runs
  # on every pull request: this pattern never lands without that check.
  '^vendor/([A-Za-z0-9_+~@-][A-Za-z0-9._+~@-]*/)*\.?[A-Za-z0-9_+~@-][A-Za-z0-9._+~@-]*$'

  # v0.3.0 build chain: each line admits only the exact paths named; vendor/ has its own subtree pattern above (REQ-VEND-001).
  # Vendoring: the dependency record (root), the regenerate-and-compare script, the provenance tool, their test.
  '^dependency-provenance\.json$'
  '^bin/vendor-check\.sh$'
  '^bin/vendor-provenance\.py$'
  '^bin/vendor-provenance-records\.py$'
  '^bin/vendoring-test\.sh$'
  '^bin/vendor-provenance-test\.sh$'
  # melange recipes (build/melange.yaml, build/melange-fips.yaml) and apko image configs
  # (build/apko.yaml, build/apko-fips.yaml).
  '^build/melange(-fips)?\.yaml$'
  # the base-layout package (0710): its recipe, its test and the files its recipe copies into our own base-layout apk
  '^build/melange-baselayout\.yaml$'
  '^build/melange-baselayout\.yaml\.tmpl$'
  '^build/baselayout/members\.txt$'
  '^build/baselayout/etc/(group|hosts|nsswitch\.conf|os-release|passwd|protocols|services)$'
  '^bin/baselayout-test\.sh$'
  '^bin/build-baselayout-apk\.sh$'
  '^bin/build-baselayout-apk-test\.sh$'
  # The one template both melange recipes are generated from (bin/gen-recipes.py).
  '^build/melange\.yaml\.tmpl$'
  '^build/apko(-fips)?\.yaml$'
  # The outbound check (0710 item 4): the module's source and its linked binary have no HTTP client and dial nothing.
  '^bin/check-no-outbound\.py$'
  '^bin/check-no-outbound-test\.sh$'
  # Committed locks: build/locks/apko.base.lock.json, build/locks/apko-fips.base.lock.json, build/locks/melange.lock.
  '^build/locks/apko(-fips)?\.base\.lock\.json$'
  '^build/locks/melange\.lock$'
  # The host tools (REQ-REFRESH-001-AC35): the data file naming the packages the Build jobs run on the runner, and the lock of their resolution.
  '^build/host-tools\.yaml$'
  '^build/locks/host-tools\.lock$'
  # The VM build inputs (REQ-REFRESH-001-AC39 to AC41): the two package lists, their locks,
  # the kernel lock and the kernel package key.
  '^build/vm-(host|guest)\.yaml$'
  '^build/locks/vm-(host|guest|kernel)\.lock$'
  '^build/vm-keys/kernel-key-6165ee59\.rsa\.pub$'
  # The archive's pinned keyring digest and package-index record (build/locks/archive-keys.sha256, archive-index.sha256).
  '^build/locks/archive-keys\.sha256$'
  '^build/locks/archive-index\.sha256$'
  # The archive pointer the daily refresh pull request moves (build/archive.json): which registry digest the build pulls its packages from.
  '^build/archive\.json$'
  # The certified Go Cryptographic Module the FIPS recipe is generated with (build/locks/fips-module.txt): one of the two data files the daily job edits.
  '^build/locks/fips-module\.txt$'
  # Signing keys: build/keys/assembly.rsa and build/keys/assembly.rsa.pub (the committed, non-secret assembly
  # key pair, rule 22) and build/keys/release.rsa.pub (the release public key).
  '^build/keys/assembly\.rsa(\.pub)?$'
  '^build/keys/release\.rsa\.pub$'
  # Build-chain scripts: build-apk, assemble-image, apko-lock, install-build-tools, release-sign-apks,
  # sealed-proof, lock-proof (.sh); apk-tool, gen-recipes, go-module-sbom (.py).
  '^bin/(build-apk|assemble-image|apko-lock|install-build-tools|release-sign-apks|sealed-proof|lock-proof)\.sh$'
  # The daily Wolfi refresh scripts and the hotfix helper its workflow calls (.github/scripts/).
  '^\.github/scripts/(refresh|create-hotfix)\.sh$'
  '^\.github/scripts/refresh\.py$'
  # The wrapper that hands the release role and its token file to a release step as AWS variables.
  '^bin/with-aws-token\.sh$'
  '^bin/(apk-tool|gen-recipes|go-module-sbom|install-host-bwrap)\.py$'
  # The shared test library and the split build-chain tests.
  '^bin/melange-apko-lib\.sh$'
  '^bin/(build-helpers|refresh|create-hotfix|build-apk|assemble-image|archive)-test\.sh$'
  '^bin/wolfi-refresh-wiring-test\.sh$'
  # OCI digest and network-probe tools.
  '^bin/(oci-digest|net-probe)\.py$'
  # The sandbox wall probe of the dry run (sandboxed-build rules 3, 5, 6): the probe, its offline test and its six test-only recipe templates.
  '^bin/chain-sandbox-probe\.sh$'
  '^bin/build-sandbox-hostile-test\.sh$'
  '^build/probe/(control|read-record|write-record|read-keydir|read-token|network)\.yaml\.tmpl$'
  # The build-apk driver's helper and the sealed-environment list it reads (REQ-BUILDAPK-001): the former inline Python
  # of bin/build-apk.sh, and the closed rule-23 variable list as data.
  '^bin/build-apk-helper\.py$'
  '^build/sealed-env\.json$'
  # Archive scripts: push, pull (.sh) and verify (.py).
  '^bin/archive-(push|pull)\.sh$'
  '^bin/archive-verify\.py$'
  # Secret-scanning configuration (paths-ignore for the committed non-secret assembly key).
  # NOTE: only the PATH is gated here, not the file's content. The PR that adds .github/secret_scanning.yml must pin
  # its content (an exact-content test) and add it to the guarded list.
  '^\.github/secret_scanning\.yml$'
  # The supply-chain harness manifest (PR #210).
  '^\.github/agent/supply-chain/harness-manifest\.json$'
  # The release identity record.
  # NOTE: only the PATH is gated here, not the file's content. The PR that adds .github/release-identity.json must
  # pin its content (an exact-content test) and add it to the guarded list.
  '^\.github/release-identity\.json$'
  # The v0.3.0 customer verification guide (docs/verify-release.md), its list of commands that cannot run on a
  # candidate (docs/verify-release.cannot-run.json) and its page checker (bin/verify-release-guide-test.sh), REQ-GUIDE-001.
  '^docs/verify-release\.md$'
  '^docs/verify-release\.cannot-run\.json$'
  '^bin/verify-release-guide-test\.sh$'
  # The release key page (docs/verify-key.md) is judged by bin/verify-key-page-test.sh, REQ-CHAIN-008.
  '^bin/verify-key-page-test\.sh$'
  '^bin/layout-archive(-test)?\.sh$'
  # The suite that judges the full suite's wiring, REQ-CI-001.
  '^bin/full-suite-wiring-test\.sh$'
  # REQ-REL-009: CI cuts a patch tag and the one release KMS key signs it: the tag signer, the tag jobs judge and their tests
  '^bin/tag-sign\.py$'
  '^bin/tag-sign-(prepare|kms|test)\.sh$'
  '^bin/patch-decide\.py$'
  '^bin/patch-decide-test\.sh$'
  '^bin/chain-tag-jobs-(judge\.py|test\.sh)$'
  '^bin/patch-tag-texts-test\.sh$'

  # The real Gradle project the benchmark builds against.
  '^bench/gradle-sample/gradlew(\.bat)?$'
  '^bench/gradle-sample/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(kts|java|properties|jar)$'
  # The acceptance expectation: which tasks the warm build must restore.
  '^bench/gradle-sample/expected-from-cache\.txt$'

  # The real Maven project the Maven acceptance workflow builds.
  '^bench/maven-sample/(\.mvn/)?([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(xml|java)$'

  # A retired release key's public half, under the day it was retired, kept so the apks it signed stay verifiable
  # (SECURITY.md); never deleted. Matches build/keys/retired/2027-11-01/release.rsa.pub; refuses
  # build/keys/retired/x/release.rsa.pub.
  '^build/keys/retired/[0-9]{4}-[0-9]{2}-[0-9]{2}/release\.rsa\.pub$'
)


# ALLOWLIST_NUL=1: the list on stdin is NUL-delimited (git ls-tree -z), so a path with a newline is one path
_delim=$'\n'
[ "${ALLOWLIST_NUL:-}" = 1 ] && _delim=''

blocked=()
while IFS= read -r -d "$_delim" path || [ -n "$path" ]; do
  [ -z "$path" ] && continue
  ok=0
  for pattern in "${ALLOW_PATTERNS[@]}"; do
    if [[ "$path" =~ $pattern ]]; then
      ok=1
      break
    fi
  done
  if [ "$ok" -eq 0 ]; then
    blocked+=("$path")
  fi
done

if [ "${#blocked[@]}" -gt 0 ]; then
  echo "blocked — file(s) not on the public-repo allowlist:" >&2
  for f in "${blocked[@]}"; do
    echo "  $f" >&2
  done
  echo "" >&2
  echo "fosterstack/cache is a PUBLIC repo. If a file genuinely belongs here," >&2
  echo "add a pattern to ALLOW_PATTERNS in bin/check-file-allowlist.sh." >&2
  echo "If it is ops/sprint/brief content, it does not belong here at all." >&2
  exit 1
fi
