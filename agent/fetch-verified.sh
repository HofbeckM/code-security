#!/bin/sh
# Downloads a file and refuses to continue unless its SHA256 matches.
#
#   fetch-verified.sh <url> <sha256> <output-file>
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: fetch-verified.sh <url> <sha256> <output-file>" >&2
    exit 2
fi

url="$1"
expected="$2"
output="$3"

curl --fail --silent --show-error --location --retry 3 --output "$output" "$url"
if ! echo "${expected}  ${output}" | sha256sum --check --status; then
    actual="$(sha256sum "$output" | cut -d ' ' -f 1)"
    echo "checksum mismatch for ${url}" >&2
    echo "  expected ${expected}" >&2
    echo "  actual   ${actual}" >&2
    rm -f "$output"
    exit 1
fi
