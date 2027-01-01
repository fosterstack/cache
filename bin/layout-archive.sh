#!/usr/bin/env bash
# bin/layout-archive.sh LAYOUT ARCH ARCHIVE TAG
# Builds a docker-save tar of the linux/ARCH image of an OCI layout, so a scanner reads it without a Docker daemon.
# TAG is the image name in the tar: grype takes the image identity from it, which is how the published VEX applies.
# Prints the config digest, sha256:<64 hex>, for the caller to check against the scanner.
set -euo pipefail
layout=${1:?}
arch=${2:?}; archive=${3:?}; tag=${4:?}
skopeo copy --override-os linux --override-arch "$arch" "oci:$layout" "docker-archive:$archive:$tag" >&2
skopeo inspect --raw "docker-archive:$archive" | jq -er .config.digest
