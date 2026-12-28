#!/usr/bin/env bash
# Which paths this public repository may hold, asked by .githooks/pre-commit; CI runs this file's own test.
#
# fosterstack/cache is PUBLIC. The specific thing this guards against is
# the private side of the company leaking into it — ops runbooks, sprint
# state, internal notes, credential architecture, a person's real identity.
# Making the repo private later does not undo a push.
#
# Reads file paths, one per line, on stdin; exits 1 and lists those that may not be here.

set -euo pipefail

ALLOW_FILES=(
  'go.mod'
  'go.sum'

  # Repo-root documentation and policy.
  'README.md'
  'SECURITY.md'
  'CONTRIBUTING.md'
  'CHANGELOG.md'
  'LICENSE'

  # Build, lint, scan and release configuration.
  '.gitignore'
  '.golangci.yml'
  '.grype.yaml'
  '.github/dependabot.yml'
  '.github/PULL_REQUEST_TEMPLATE.md'
  '.github/policy/allowed_signers'
  '.github/policy/github-web-flow.gpg'
  # The suite guard (REQ-TEST-001).
  'bin/suite-guard.sh'

  'bin/provenance-names-the-build-test.sh'
  'bin/release-records-rekor-entries-test.sh'
  'bin/hotfix-tag-test.sh'
  'tools/requirements/go.mod'
  'tools/requirements/go.sum'

  # This mechanism itself.
  '.githooks/pre-commit'
  'bin/check-file-allowlist.sh'
  'bin/check-file-allowlist-test.sh'
  'bin/vex-forms.py'
  'bin/vex-forms-test.sh'
  'bin/vex-index.py'
  'bin/release-layout.py'
  'bin/check-version-literals.sh'
  'bin/coverage-gate.sh'
  'bin/rescan-statement.py'
  'bin/rescan-statement-test.sh'
  'bin/version-script-test.sh'
  'bin/gen-recipes-lock-test.sh'
  'bin/analyze-egress-trace.py'
  'bin/install-scanner.sh'
  'bin/panel.py'
  'bin/acceptance-gradle-test.sh'
  'bin/acceptance-gradle-pq-test.sh'
  'bin/acceptance-gradle-pq.sh'
  'bin/acceptance-err-trap-test.sh'
  'bin/acceptance-common.sh'
  'bin/acceptance-gradle-statusz.java'
  'bin/check-acceptance-java-test.sh'
  'bin/persona-uat-agent.py'
  'bin/persona-uat-provider.py'
  'bin/persona-uat.py'
  'bin/persona-uat-agent-test.sh'
  'bin/persona-uat-test.sh'
  'bin/persona-uat-decrypt.sh'
  'bin/persona-uat-recipient.pem'
  'bin/persona-uat-tools.json'
  'bin/persona-uat-requirements.txt'
  'bin/inspector-gate.py'
  'bin/inspector-validate.py'
  'bin/grype-scan.sh'
  # The v0.3.0 release chain, Sign boundary (PR 1): the verifier and
  # the Sigstore PUBLIC trust material the release policy pins (exact names: a private key never matches)
  'bin/chain-verify.py'
  'bin/chain_common.py'
  '.github/policy/rekor.pub'
  '.github/policy/fulcio-chain.pem'
  '.github/policy/release-key-root.pub'
  '.github/policy/release-key-manifest.sig'
  'test-evidence/witness-real/build-collection.real.txt'
  'test-evidence/witness-real/apk-collection.real.txt'
  'test-evidence/witness-real/scanners-collection.real.txt'
  # Build and Rebuild: the Witness wrapper, the stage scripts, the version script and the helpers.
  'bin/witnessed.sh'
  'bin/witness-sign-staged.sh'
  'bin/build-archives.py'
  'bin/chain_items.py'
  'bin/chain-check-scripts-fixtures.txt'
  'bin/chain-known-red.py'
  'test-evidence/known-red.json'
  # Check: the check scripts and their helpers, the shared acceptance suites.
  'bin/check-fips.sh'
  'bin/check-artifacts.sh'
  'bin/check-acceptance.sh'
  'bin/check-guide.sh'
  'bin/check-guide-plan.py'
  'bin/check-image-platforms.py'
  'bin/check-bind.py'
  'bin/check-osv-vex.py'
  'bin/guide_plan_judge.py'
  'bin/acceptance-gradle.sh'
  'bin/acceptance-gradle-capped.sh'
  'bin/acceptance-maven.sh'
  'bin/acceptance-maven-capped.sh'
  'bin/acceptance-egress.sh'
  'bin/acceptance-k8s.sh'
  'bin/acceptance-serve.sh'
  'bin/acceptance-k8s-manifests.py'
  'bin/acceptance-k8s-smoke.py'
  # Check's source scan: the script, and the tool module whose go.sum pins govulncheck.
  'bin/check-govulncheck.py'
  'tools/govulncheck/go.mod'
  'tools/govulncheck/go.sum'
  # The rc-proof marker helper (REQ-CHAIN-001-AC6): the one definition of the chain-file set.
  'bin/chain-bytes-sha.py'
  # Release: the Witness-step scripts, and the post-publish planner.
  'bin/release-verify.sh'
  'bin/release-apks.sh'
  'bin/release-publish.sh'
  'bin/release-sign.sh'
  'bin/release-signatures.sh'
  'bin/release-stage.sh'
  'bin/release-assets.sh'
  'bin/promote-plan.sh'
  'bin/release-tag-verify.sh'
  'bin/release-candidate-compare.sh'
  'bin/release-merge.sh'
  'VERSION'
  'bin/nothing-to-release.sh'
  'bin/release-metadata.py'
  'bin/release-gate.py'
  'bin/release-sign-verify.sh'
  'bin/release-common.sh'
  'bin/release-signing-test.sh'
  # The Python test under .github/agent/bin (the Gradle wrapper pins, REQ-SUP-001).
  '.github/agent/bin/tests/test_pin_plain_forms.py'

  # Vendoring: the dependency record (root), the regenerate-and-compare script, the provenance tool.
  'dependency-provenance.json'
  'bin/vendor-check.sh'
  'bin/vendor-provenance.py'
  'bin/vendor-provenance-records.py'
  # melange recipes (build/melange.yaml, build/melange-fips.yaml) and apko image configs
  # (build/apko.yaml, build/apko-fips.yaml).
  'build/melange-fips.yaml'
  'build/melange.yaml'
  # the base-layout package: its recipe and the files its recipe copies into our own base-layout apk
  'build/melange-baselayout.yaml'
  'build/melange-baselayout.yaml.tmpl'
  'build/baselayout/members.txt'
  'build/baselayout/etc/group'
  'build/baselayout/etc/hosts'
  'build/baselayout/etc/nsswitch.conf'
  'build/baselayout/etc/os-release'
  'build/baselayout/etc/passwd'
  'build/baselayout/etc/protocols'
  'build/baselayout/etc/services'
  'bin/build-baselayout-apk.sh'
  # The one template both melange recipes are generated from (bin/gen-recipes.py).
  'build/melange.yaml.tmpl'
  'build/apko-fips.yaml'
  'build/apko.yaml'
  # The outbound check: the module's source and its linked binary have no HTTP client and dial nothing.
  'bin/check-no-outbound.py'
  'bin/check-no-outbound-test.sh'
  # Committed locks: build/locks/apko.base.lock.json, build/locks/apko-fips.base.lock.json, build/locks/melange.lock.
  'build/locks/apko-fips.base.lock.json'
  'build/locks/apko.base.lock.json'
  'build/locks/melange.lock'
  # The host tools (REQ-REFRESH-001-AC35): the packages the Build jobs run on the runner, and their lock.
  'build/host-tools.yaml'
  'build/locks/host-tools.lock'
  # The archive's pinned keyring digest and package-index record.
  'build/locks/archive-keys.sha256'
  'build/locks/archive-index.sha256'
  # The archive pointer the daily refresh moves: which registry digest the build pulls its packages from.
  'build/archive.json'
  # The certified Go Cryptographic Module the FIPS recipe is generated with: a data file the daily job edits.
  'build/locks/fips-module.txt'
  # Signing keys: build/keys/assembly.rsa and build/keys/assembly.rsa.pub (the committed, non-secret assembly
  # key pair) and build/keys/release.rsa.pub (the release public key).
  'build/keys/assembly.rsa.pub'
  'build/keys/assembly.rsa'
  'build/keys/release.rsa.pub'
  # Build-chain scripts: apk-common, build-apk, assemble-image, install-build-tools, release-sign-apks,
  # sealed-proof, lock-proof (.sh); apk-tool, apk_sections, gen-recipes, go-module-sbom (.py).
  'bin/apk-common.sh'
  'bin/build-apk.sh'
  'bin/assemble-image.sh'
  'bin/install-build-tools.sh'
  'bin/release-sign-apks.sh'
  'bin/sealed-proof.sh'
  'bin/lock-proof.sh'
  # The daily Wolfi refresh scripts and the hotfix helper its workflow calls (.github/scripts/).
  '.github/scripts/refresh.sh'
  '.github/scripts/create-hotfix.sh'
  '.github/scripts/build.sh'
  '.github/scripts/version.sh'
  '.github/scripts/refresh.py'
  # The wrapper that hands the release role and its token file to a release step as AWS variables.
  'bin/with-aws-token.sh'
  'bin/cosign-sign.sh'
  'bin/apk-tool.py'
  'bin/apk_sections.py'
  'bin/gen-recipes.py'
  'bin/go-module-sbom.py'
  'bin/install-host-bwrap.py'
  # OCI digest and network-probe tools.
  'bin/oci-digest.py'
  'bin/net-probe.py'
  'bin/apko-lock-check.py'
  # The sandbox wall probe of the dry run: the probe and its test-only recipe templates.
  'bin/chain-sandbox-probe.sh'
  'build/probe/control.yaml.tmpl'
  'build/probe/read-record.yaml.tmpl'
  'build/probe/write-record.yaml.tmpl'
  'build/probe/read-keydir.yaml.tmpl'
  'build/probe/read-token.yaml.tmpl'
  'build/probe/network.yaml.tmpl'
  # The build-apk driver's helper and the sealed-environment list it reads (REQ-BUILDAPK-001): the former inline Python
  # of bin/build-apk.sh, and the closed rule-23 variable list as data.
  'bin/build-apk-helper.py'
  'build/sealed-env.json'
  'build/network-errors.txt'
  # Archive scripts: push, pull (.sh) and verify (.py).
  'bin/archive-push.sh'
  'bin/archive-pull.sh'
  'bin/archive.py'
  'bin/layout-archive.sh'
  # REQ-REL-009: the tag signer's notes.
  'bin/tag-notes.py'

  # The real Gradle project the benchmark builds against.
  'bench/gradle-sample/gradlew.bat'
  'bench/gradle-sample/gradlew'
  # The acceptance expectation: which tasks the warm build must restore.
  'bench/gradle-sample/expected-from-cache.txt'
  'bench/gradle-sample/gradle/verification-metadata.xml'
  'bench/maven-sample/.mvn/maven.config'
  'bench/maven-sample/.mvn/checksums/checksums-central-8fac3ebd6edbaca3c794783fa38088af0aa128e7.sha256'
  'bench/android-sample/expected-from-cache.txt'
  'bench/android-sample/gradle/osv-scanner.toml'
)

ALLOW_PATTERNS=(
  # Go source and module graph — the actual product.
  '^(cmd|internal)/[A-Za-z0-9._/-]+\.go$'

  # Published documentation, plus the Grafana dashboard operators import.
  '^docs/[A-Za-z0-9._-]+\.md$'
  '^docs/[A-Za-z0-9._-]+\.json$'

  # CI/CD. Only the path is matched: a workflow file may live here, and this
  # check says nothing about what the file contains.
  '^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$'
  # Policy lists: the single sources of truth for the required-check set
  # and the scanner set, read by the release
  # workflows.
  '^\.github/policy/[A-Za-z0-9._-]+\.json$'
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
  '^docs/quality/[A-Za-z0-9._-]+\.md$'
  '^docs/quality/releases/[A-Za-z0-9._-]+\.md$'
  '^tools/requirements/[A-Za-z0-9._-]+\.go$'
  '^\.github/agent/tests/[A-Za-z0-9._-]+\.(sh|py)$'

  # Test inputs under .github/agent/fixtures: recorded advisory JSON, and the tiny Go modules that produced the real
  # govulncheck fixtures.
  '^\.github/agent/fixtures/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.json$'
  # The fixture modules are stored ENTIRELY as .fixture files — go.mod.fixture / go.sum.fixture
  # AND the sources as *.go.fixture — and materialized into a throwaway temp module at test time
  # (.github/agent/tests/govulncheck-fixtures-test.sh). Storing go.mod/go.sum would re-index the deliberate
  # vulnerable pin (golang.org/x/text v0.3.0) in the dependency graph; storing a plain *.go with
  # no manifest would fold these package-main sources into the parent module and break
  # `go ./...` / gosec. So a plain go.mod / go.sum / *.go here is intentionally NOT allowed.
  '^\.github/agent/fixtures/govulncheck/src/[A-Za-z0-9._-]+/(go\.(mod|sum)|[A-Za-z0-9._-]+\.go)\.fixture$'

  # The vendored tree (REQ-VEND-001), names only: no dot directory; only the last component may start with one dot.
  # Its content is judged by bin/vendor-check.sh in CI: this pattern never lands without that check.
  '^vendor/([A-Za-z0-9_+~@-][A-Za-z0-9._+~@-]*/)*\.?[A-Za-z0-9_+~@-][A-Za-z0-9._+~@-]*$'
  '^bench/gradle-sample/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(kts|java|properties|jar)$'

  # The real Android project the Android acceptance suite builds, with Gradle's checksums of what it downloads.
  '^bench/android-sample/([A-Za-z0-9._-]+/)*[A-Za-z0-9._-]+\.(kts|kt|xml|properties)$'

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
  for name in "${ALLOW_FILES[@]}"; do
    if [[ "$path" == "$name" ]]; then
      ok=1
      break
    fi
  done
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
