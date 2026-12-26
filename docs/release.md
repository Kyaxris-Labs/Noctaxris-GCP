# Release checklist

How to cut a public Noctaxris-GCP release (example: **1.10.0**). Docker Hub image: **`kyaxris/noctaxris-gcp`**.

## Secrets (GitHub Actions)

Set on the canonical repo [`Kyaxris-Labs/Noctaxris-GCP`](https://github.com/Kyaxris-Labs/Noctaxris-GCP) (Settings → Secrets and variables → Actions). Never commit credentials.

| Secret | Purpose |
|--------|---------|
| `DOCKERHUB_USERNAME` | Docker Hub account or org username that owns `kyaxris/noctaxris-gcp` |
| `DOCKERHUB_TOKEN` | Docker Hub [access token](https://docs.docker.com/docker-hub/access-tokens/) with push rights (not the account password) |

Forks skip publish with a log line. Missing secrets fail closed on schedule and on dispatch for the canonical repo.

## Before the tag

1. Bump `VERSION` (plain text, e.g. `1.10.0`) and keep `internal/version/version.go` (and Dockerfile `ARG VERSION`) in sync.
2. Move CHANGELOG notes under `## 1.10.0` (feature-oriented sections; no internal delivery labels).
3. Confirm PR CI is green (`unit`, `compose-static`, `race`, `image`, `sbom`, `govulncheck`, `smoke-core`). Release also runs required gates (`ci-required.yml`). Run `bash docker/smoke-nested.sh` when the release touches DinD / nested paths.
4. Confirm docs still describe loopback defaults and default-on nested DinD (privileged and host-gateway overlays stay opt-in).

## Cut the release

```bash
# On the commit you intend to ship (main tip after merge):
git tag -a v1.10.0 -m "Release Noctaxris-GCP 1.10.0"
git push origin v1.10.0
```

Pushing tag `v*` runs [`.github/workflows/release.yml`](../.github/workflows/release.yml). That workflow first runs the required CI gates ([`.github/workflows/ci-required.yml`](../.github/workflows/ci-required.yml): unit, compose-static, govulncheck, race, image, smoke-core) against the tagged commit. Docker Hub push runs only when those gates succeed. Then it builds `docker/Dockerfile` and pushes:

| Tag | Meaning |
|-----|---------|
| `kyaxris/noctaxris-gcp:1.10.0` | Exact semver |
| `kyaxris/noctaxris-gcp:1.10` | Major.minor |
| `kyaxris/noctaxris-gcp:1` | Major |
| `kyaxris/noctaxris-gcp:latest` | Latest tagged release |
| `kyaxris/noctaxris-gcp:sha-<short>` | Git short SHA |

Then create the GitHub Release for `v1.10.0` (UI or `gh release create v1.10.0 --notes-file ...`) using the CHANGELOG `1.10.0` section.

Optional: Actions → **release** → Run workflow with an existing tag if you need to re-push Hub tags after fixing secrets.

## Nightly (separate)

[`.github/workflows/docker-nightly.yml`](../.github/workflows/docker-nightly.yml) runs on a UTC cron and `workflow_dispatch`. It first runs the required CI gates (`ci-required.yml`), then pushes `nightly`, `nightly-YYYYMMDD`, and `sha-<short>` only when those gates succeed. It does **not** move `latest` or semver tags.

## Local image check

```bash
docker build -f docker/Dockerfile --build-arg VERSION=1.10.0 -t kyaxris/noctaxris-gcp:local .
# Run with unique roots (see README); then:
curl -sS http://127.0.0.1:4588/_noctaxris-gcp/version
# 1.10.0
```

## Related

- Ops / CI matrix: [ops.md](ops.md)
- Security posture: [security-defaults.md](security-defaults.md)
