#!/bin/sh
# Lint in Debian (als root, verändert das System: nur in einem
# Wegwerf-Container). Aufruf aus tests/run-in-container.sh (podman) oder
# direkt im CI-Container. $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	shellcheck pyflakes3 gitleaks >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
