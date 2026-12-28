#!/usr/bin/env bash
# bin/nothing-to-release.sh RANGE: exit 0 when the change RANGE (as git diff takes it) touches only files that
# change nothing a customer gets. A file not named here needs a release. An empty change does not count.
set -euo pipefail
files=$(git -c core.quotePath=false diff --name-only --no-renames "$1")
[ -n "$files" ] || exit 1
while IFS= read -r file; do
  case $file in
    # what a customer reads on GitHub
    README.md|SECURITY.md|CONTRIBUTING.md|CHANGELOG.md|docs/*) ;;
    # tests, samples and records of the repository
    bench/*|requirements/*|test-evidence/*|tools/*|build/probe/*|cmd/*_test.go|internal/*_test.go) ;;
    .githooks/*|.gitignore|.golangci.yml|.grype.yaml) ;;
    # workflows and their helpers
    .github/workflows/*|.github/agent/*|.github/dependabot.yml|.github/PULL_REQUEST_TEMPLATE.md) ;;
    .github/scripts/refresh.sh|.github/scripts/refresh.py|.github/scripts/create-hotfix.sh) ;;
    # packages that only help build the image, and the recipes generated from the templates
    build/archive.json|build/locks/archive-index.sha256|build/locks/melange.lock) ;;
    build/locks/host-tools.lock|build/host-tools.yaml|build/melange*.yaml) ;;
    # test, check and release scripts
    bin/*-test.sh|bin/acceptance-*|bin/check-*|bin/persona-uat*|bin/release-*) ;;
    bin/analyze-egress-trace.py|bin/archive-push.sh|bin/chain*|bin/coverage-gate.sh|bin/docs-only.sh) ;;
    bin/grype-scan.sh|bin/guide_plan_judge.py|bin/inspector-*|bin/install-scanner.sh|bin/layout-archive.sh) ;;
    bin/lock-proof.sh|bin/nothing-to-release.sh|bin/panel.py|bin/promote-plan.sh) ;;
    bin/rescan-statement.py|bin/sealed-proof.sh|bin/suite-guard.sh|bin/tag-notes.py) ;;
    bin/cosign-sign.sh|bin/vendor-check.sh|bin/vendor-provenance*.py|bin/with-aws-token.sh|bin/witness*.sh) ;;
    *) echo "$file needs a release"; exit 1 ;;
  esac
done <<< "$files"
