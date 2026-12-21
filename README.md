# Comail Relay

Relay provides authenticated SMTP sending, a durable queue, sending controls,
and account administration.

## Build and test

Relay uses Go 1.26.12. Go checks the dependencies pinned in `go.mod` against
`go.sum`.

Download and verify the Go modules. Then build the Relay executable and run the
root module tests offline.

```sh
export GOTOOLCHAIN=go1.26.12
go mod download
go mod verify
GOTOOLCHAIN=go1.26.12 GOPROXY=off go build -mod=readonly ./cmd/relay
GOTOOLCHAIN=go1.26.12 GOPROXY=off go test -mod=readonly ./...
```

## Full checks

Use Bash, Python 3, Go 1.26.12, and `staticcheck` 2026.1. From the repository
root, run the full check.

```sh
bash scripts/check.sh
```

The script uses cached Go modules and sets `GOPROXY=off`. It checks both Go
modules and rebuilds CSS to compare with `web/static/app.css`. The CSS check
downloads Tailwind v4.3.0 on a cold cache and verifies its SHA-256 checksum on
every run.

## Linux amd64 builds

The loop uses `jq` to read the source revision. It builds six executables for
Linux amd64 and embeds the snapshot version and revision.

```sh
source_sha=$(jq -r .source_sha PUBLIC_SOURCE.json)
export GOTOOLCHAIN=go1.26.12 GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
flags="-buildid= -X github.com/comail-atproto/comail-relay/pkg/buildinfo.Version=$(cat VERSION) -X github.com/comail-atproto/comail-relay/pkg/buildinfo.Commit=$source_sha"
for service in relay web labeler label-api webhook-bridge eu-warmer; do
  go build -mod=readonly -trimpath -ldflags="$flags" -o "bin/$service" "./cmd/$service"
done
```

## Source snapshots

This repository contains reviewed source snapshots. `PUBLIC_SOURCE.json` records
the source revision and verified deployment used for each snapshot. Public
commits have independent history. The Comail Tangled repository mirrors approved
public commits and release tags.

## Contributing

Relay is licensed under AGPL-3.0-or-later. Preserve copyright, license, and
third-party notices. Contributions require review. Disclosure and model
attribution for AI-assisted work are optional.

## Configuration and credentials

Warming requires explicitly configured sender domains. Never put credentials,
customer identities, or deployment-specific configuration in source.

## Staging defaults

The staging config loader defaults to the host name `comail-staging` and marker
file `/etc/comail-staging-marker`. You can override both load-time checks in the
staging config. To treat a running instance as staging, Relay checks the
environment, a hostname containing `staging`, and the default marker file. The staging development mint
uses `comail-staging-dev-mint` if the request has no User-Agent.
