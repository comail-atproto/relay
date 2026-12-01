# Comail Relay

Relay provides authenticated SMTP sending, a durable queue, sending controls,
and account administration. Inbox and Habitat are separate private applications.

This repository contains reviewed source snapshots. `PUBLIC_SOURCE.json` records
the private source revision and verified deployment used for each snapshot.
Public commits have independent history. The Comail Tangled repository mirrors
approved public commits and release tags.

## Build and test

Use Go 1.26.11. Dependencies are pinned in `go.mod` and verified against `go.sum`; a build needs no private repository access.

```sh
export GOTOOLCHAIN=go1.26.11
go mod download
go mod verify
GOTOOLCHAIN=go1.26.11 GOPROXY=off go build -mod=readonly ./cmd/relay
GOTOOLCHAIN=go1.26.11 GOPROXY=off go test -mod=readonly ./...
```

The complete checks also use staticcheck 2026.1 and the checksum-verified
Tailwind builder: `bash scripts/check.sh`.
To build all six services with the snapshot's version and revision:

```sh
source_sha=$(jq -r .source_sha PUBLIC_SOURCE.json)
export GOTOOLCHAIN=go1.26.11 GOPROXY=off CGO_ENABLED=0 GOOS=linux GOARCH=amd64
flags="-buildid= -X github.com/comail-atproto/comail-relay/pkg/buildinfo.Version=$(cat VERSION) -X github.com/comail-atproto/comail-relay/pkg/buildinfo.Commit=$source_sha"
for service in relay web labeler label-api webhook-bridge eu-warmer; do
  go build -mod=readonly -trimpath -ldflags="$flags" -o "bin/$service" "./cmd/$service"
done
```

Warming requires explicitly configured sender domains. Never put credentials,
customer identities, or deployment-specific configuration in source.

Relay is licensed under AGPL-3.0-or-later. Preserve copyright, license and
third-party notices. Contributions require review; AI use
does not require disclosure or model attribution.

Staging defaults use the host name `comail-staging` and marker file
`/etc/comail-staging-marker`. Staging configuration may override the load-time
host and marker checks.
The runtime gate still requires a staging environment, a hostname containing
`staging`, and the default marker file. The staging development mint uses
`comail-staging-dev-mint` as its fallback User-Agent when one is absent.
