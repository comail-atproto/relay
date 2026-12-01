#!/usr/bin/env bash
# build-tailwind.sh — compile web/styles/tailwind.css → web/static/app.css
# using a pinned, sha256-verified Tailwind v4 standalone CLI binary.
#
# The CLI version and platform hashes are pinned. CI compares the rebuilt
# output with the committed bundle through scripts/check-tailwind.sh.
#
# TAILWIND_CACHE_DIR lets a read-only Nix source use a writable CI cache.
# Cached binaries are skipped if their on-disk sha256 still matches.

set -euo pipefail

TAILWIND_VERSION="v4.3.0"

# sha256sums from https://github.com/tailwindlabs/tailwindcss/releases/download/v4.3.0/sha256sums.txt
SHA256_LINUX_X64="73f0e5459054e5cfaa8ab6f3b940f3fbe0f13cc7fd83bc24e7c655033c203400"
SHA256_LINUX_ARM64="8f48dcb72be3b351c10563c5329b4638ba8516820dc3b3a1609625a166e87cbd"
SHA256_MACOS_ARM64="56b4bbc62dbdc4614a78930d9c6986423a2ec63e4e640144a59a5d95c914322e"
SHA256_MACOS_X64="2ba252f770817091e6d0d12a84e0dd531bcc29aad1bfd9d976a3aff1a071b67a"

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CACHE_DIR="${TAILWIND_CACHE_DIR:-${REPO_ROOT}/.cache/tailwind/${TAILWIND_VERSION}}"
INPUT="${REPO_ROOT}/web/styles/tailwind.css"
OUTPUT="${REPO_ROOT}/web/static/app.css"

if [[ $# -eq 2 ]]; then
	INPUT="$1"
	OUTPUT="$2"
elif [[ $# -ne 0 ]]; then
	echo 'usage: build-tailwind.sh [input.css output.css]' >&2
	exit 2
fi

# Linux uses the glibc CLI variant inside the Debian CI container.
detect_platform() {
	local os arch
	os="$(uname -s)"
	arch="$(uname -m)"
	case "${os}-${arch}" in
		Linux-x86_64)         echo "tailwindcss-linux-x64 ${SHA256_LINUX_X64}" ;;
		Linux-aarch64|Linux-arm64) echo "tailwindcss-linux-arm64 ${SHA256_LINUX_ARM64}" ;;
		Darwin-arm64)         echo "tailwindcss-macos-arm64 ${SHA256_MACOS_ARM64}" ;;
		Darwin-x86_64)        echo "tailwindcss-macos-x64 ${SHA256_MACOS_X64}" ;;
		*)
			echo "build-tailwind.sh: unsupported platform ${os}-${arch}" >&2
			echo "Supported: Linux x86_64/arm64, Darwin arm64/x86_64." >&2
			exit 1
			;;
	esac
}

verify_sha256() {
	local file="$1" expected="$2" actual
	if command -v sha256sum >/dev/null 2>&1; then
		actual="$(sha256sum "${file}" | awk '{print $1}')"
	else
		# macOS without coreutils.
		actual="$(shasum -a 256 "${file}" | awk '{print $1}')"
	fi
	if [[ "${actual}" != "${expected}" ]]; then
		echo "build-tailwind.sh: sha256 mismatch for ${file}" >&2
		echo "  expected: ${expected}" >&2
		echo "  actual:   ${actual}" >&2
		return 1
	fi
}

main() {
	read -r asset_name expected_sha < <(detect_platform)
	local binary="${CACHE_DIR}/${asset_name}"
	local url="https://github.com/tailwindlabs/tailwindcss/releases/download/${TAILWIND_VERSION}/${asset_name}"

	mkdir -p "${CACHE_DIR}"

	# Skip download if cached binary already matches the pinned hash.
	if [[ -x "${binary}" ]] && verify_sha256 "${binary}" "${expected_sha}" 2>/dev/null; then
		:
	else
		echo "build-tailwind.sh: downloading ${asset_name} ${TAILWIND_VERSION}"
		curl --fail --location --show-error --silent --retry 3 \
			--output "${binary}" "${url}"
		verify_sha256 "${binary}" "${expected_sha}"
		chmod +x "${binary}"
	fi

	if [[ ! -f "${INPUT}" ]]; then
		echo "build-tailwind.sh: missing input ${INPUT}" >&2
		exit 1
	fi

	mkdir -p "$(dirname "${OUTPUT}")"
	echo "build-tailwind.sh: compiling ${INPUT} → ${OUTPUT}"
	"${binary}" --input "${INPUT}" --output "${OUTPUT}" --minify
	echo "build-tailwind.sh: ok ($(wc -c <"${OUTPUT}" | tr -d ' ') bytes)"
}

main "$@"
