# Upstream Sync, Build and Release

## 1. Monthly refresh (scheduled, 1st of month)

1. Find the latest contrib release tag (`gh api repos/open-telemetry/opentelemetry-collector-contrib/releases`).
   Upstream releases about every two weeks; a monthly refresh jumps to the newest tag and reads both changelogs.
2. `git -C ../contrib fetch --depth 1 origin tag <tag> && git -C ../contrib checkout <tag>`.
3. Read the matching core versions from `../contrib/extension/*/go.mod`
   (example: contrib v0.163.0 ↔ core `v1.69.0` stable modules / `v0.163.0` unstable modules).
4. Bump `distributions/*/manifest.yaml` and every `components/**/go.mod` to those versions; `go mod tidy`.
5. Regenerate with `mdatagen` at the same version.
6. Build both distributions with `builder` (OCB) at the matching version.
7. Run all test layers (04-test-strategy.md).
8. Open a PR titled `chore(upstream): contrib <old> → <new>` with the changelog sections for components
   used in either manifest, and any breaking-change notes.

Script: `scripts/refresh-upstream.sh [--tag vX] [--dry-run]`. CI workflow: `.github/workflows/upstream-refresh.yml`.

## 2. Build

- `make build-agent`, `make build-gateway`, `make build` (both), `make test`, `make e2e`, `make bench`.
- Go module cache and build cache are cached in CI (`GOMODCACHE`, `GOCACHE`).
- Builds pull modules through the Go proxy (an internal proxy is recommended; `GOFLAGS=-mod=mod`, `GONOSUMDB` empty).
- Manifests use `replaces:` only for `custom/components/*` local modules during development.

## 3. Release

- Tool: GoReleaser (also used by `open-telemetry/opentelemetry-collector-releases`).
- Artifacts: agent binaries + deb/rpm/msi; gateway container image (multi-arch).
- Signing: cosign (keyless in CI); SBOM: syft; provenance: SLSA generator.
- Version: own semver tag `vX.Y.Z`; release notes include `upstream: contrib vA.B.C, core vD.E.F`.
- Release trigger: tag on `main` after the refresh PR (or a feature PR) merges.
