#!/usr/bin/env bash
# Builds a tsdnsproxy image from a git ref and runs the upgrade harness
# against it on an offline tailnet (testcontrol, local DERP and STUN, fake
# upstream DNS). Needs Docker with BuildKit and Go.
#
#   e2e/run.sh <git-ref> <label> <profile>
#
# profile: v120 (v1.2.0 flag names), legacy (main before the flag
# simplification), v121 (final v1.2.1 flag names).
# Results land in $E2E_OUT (default /tmp/e2e-out) as results-<label>.json.
set -euo pipefail

ref=$1 label=$2 profile=$3
repo=$(git rev-parse --show-toplevel)
out=${E2E_OUT:-/tmp/e2e-out}
wt=$(mktemp -d)
mkdir -p "$out"

git -C "$repo" worktree add -f "$wt" "$ref" >/dev/null
trap 'git -C "$repo" worktree remove -f "$wt"' EXIT
sha=$(git -C "$wt" rev-parse --short HEAD)

dockerfile=$wt/Dockerfile
if [[ ${E2E_SKIP_APK:-0} == 1 ]]; then
	# The builder's apk step only adds git and ca-certificates, which the Go
	# build does not need when GOPROXY is reachable.
	dockerfile=$wt/Dockerfile.e2e
	sed '/apk add --no-cache git ca-certificates/d' "$wt/Dockerfile" >"$dockerfile"
fi
DOCKER_BUILDKIT=1 docker build -f "$dockerfile" --build-arg "VERSION=e2e-$label-$sha" -t "tsdnsproxy-e2e:$label" "$wt"

cd "$(dirname "$0")"
E2E_SRC=$wt E2E_IMAGE=tsdnsproxy-e2e:$label E2E_PROFILE=$profile E2E_LABEL=$label E2E_OUT=$out \
	go test -v -count=1 -timeout 40m -run TestUpgrade .
