#!/usr/bin/env bash
# Refresh third_party/identity-platform: the part of the identity-platform repository that this project compiles.
# Takes committed code only, without tests, and records the commit. Needed only to pick up a newer version.
#   scripts/sync-identity-platform.sh [path to an identity-platform checkout]
set -euo pipefail
src="$(cd "${1:-$HOME/development/identity-platform}" && pwd)"
root="$(cd "$(dirname "$0")/.." && pwd)"; dst="$root/third_party/identity-platform"
mod=github.com/vertix/identity-platform/identity
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
git -C "$src" archive HEAD identity otel/workloadauthextension | tar -x -C "$tmp"
packages="$({
  (cd "$tmp/identity" && go list -deps ./cmd/identity-agent ./agentid)
  (cd "$tmp/otel/workloadauthextension" && go list -deps .)
  # what this repository imports directly, and everything that needs
  imports="$(grep -rhoE --include='*.go' "\"$mod/[^\"]+\"" "$root/components" "$root/services" "$root/test" "$root/internal" | tr -d '"' | sort -u)"
  (cd "$tmp/identity" && go list -deps $imports)
} | grep "^$mod/" | sed "s#^$mod/##" | sort -u)"
rm -rf "$dst/identity" "$dst/otel"; mkdir -p "$dst/identity" "$dst/otel/workloadauthextension"
copy() { # DIR: the Go files of one package, without its tests
  mkdir -p "$dst/$1"; find "$tmp/$1" -maxdepth 1 -name '*.go' ! -name '*_test.go' -exec cp {} "$dst/$1/" \;
}
for p in $packages; do copy "identity/$p"; done
copy otel/workloadauthextension
cp "$tmp"/identity/go.{mod,sum} "$dst/identity/"; cp "$tmp"/otel/workloadauthextension/go.{mod,sum} "$dst/otel/workloadauthextension/"
(cd "$dst/identity" && go mod tidy -e >/dev/null 2>&1; go build ./...)
(cd "$dst/otel/workloadauthextension" && go mod tidy -e >/dev/null 2>&1; go build ./...)
cat >"$dst/README.md" <<EOF
# identity-platform (copy)

The packages of the identity-platform repository that this project compiles: workload certificates, access tokens,
the signed trust list, the identity agent and the collector extension \`workloadauth\`. Copied from commit \`$(git -C "$src" rev-parse HEAD)\`, without tests.

Do not edit it here. Change identity-platform, commit there, then run \`scripts/sync-identity-platform.sh\`.
EOF
echo "copied $(find "$dst" -name '*.go' | wc -l | tr -d ' ') Go files from $(git -C "$src" rev-parse --short HEAD)"
