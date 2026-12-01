#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
output="$(mktemp "${TMPDIR:-/tmp}/comail-relay-css.XXXXXX")"
trap 'rm -f "$output"' EXIT

cd "$repo_root"
bash scripts/build-tailwind.sh web/styles/tailwind.css "$output"
if ! cmp -s "$output" web/static/app.css; then
	echo 'web/static/app.css differs from the pinned Tailwind build' >&2
	exit 1
fi
echo 'Relay Tailwind CSS bundle matches the committed asset.'
