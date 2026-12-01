#!/usr/bin/env bash
set -euo pipefail
export GOWORK=off
export GOPROXY=off
export GOTOOLCHAIN=go1.26.11
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$repo_root"
check_source() {
  if [[ -d tests/acceptance && ! -f tests/acceptance/handoff/staging.go ]]; then
    echo 'Prepare shared test source first: bash scripts/prepare-acceptance.sh /path/to/comail-acceptance' >&2
    return 1
  fi
  local unformatted
  unformatted="$(git ls-files --cached --others --exclude-standard '*.go' | while IFS= read -r file; do
    case "$file" in vendor/*) continue ;; esac
    [[ -f "$file" ]] || continue
    gofmt -l "$file"
  done)"
  if [[ -n "$unformatted" ]]; then
    printf 'Run gofmt on:\n%s\n' "$unformatted"
    return 1
  fi
  if [[ -f pkg/appcontrol/store_wire.go ]]; then
    (cd pkg/appcontrol && go run -mod=readonly ../../internal/cmd/genappcontrol -check)
  fi
  bash scripts/check-tailwind.sh
  python3 -B -m unittest scripts/test_module_boundary.py
  if [[ -f scripts/publish-lexicons.sh ]]; then
    python3 -B -m unittest scripts/test_publish_lexicons.py
  fi
}
check_module() {
  if [[ "${1:-source}" == source ]]; then check_source; fi
  go test -race -mod=readonly -json ./...
  printf 'Starting root build\n'
  time go build -mod=readonly ./...
  printf 'Starting root static analysis\n'
  time staticcheck -go 1.26.11 ./...
}
check_operatorclient() {
  (
    cd operatorclient
    go test -race -mod=readonly ./...
    staticcheck -go 1.26.11 ./...
  )
}
case "${1:-all}" in
  root)
    check_module
    check_operatorclient
    ;;
  runtime)
    # Root checks every package; this lane repeats only the privacy canary.
    go test -mod=readonly -race -run TestPIIDoesNotLeak -count=10 ./cmd/relay
    ;;
  all)
    check_module
    check_operatorclient
    go test -mod=readonly -race -run TestPIIDoesNotLeak -count=10 ./cmd/relay
    ;;
  *)
    printf 'usage: %s [root|runtime|all]\n' "$0" >&2
    exit 2
    ;;
esac
