#!/bin/sh
# Downloads a file and refuses to continue unless its checksum matches.
#
#   fetch-verified.sh <url> <sha256|sha512> <output-file>
#
# The digest algorithm follows from the length (64 or 128 hex characters).
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: fetch-verified.sh <url> <sha256|sha512> <output-file>" >&2
    exit 2
fi

url="$1"
expected="$2"
output="$3"

curl --fail --silent --show-error --location --retry 3 --output "$output" "$url"
case "${#expected}" in
    64) sum_tool=sha256sum ;;
    128) sum_tool=sha512sum ;;
    *)
        echo "checksum must be a SHA256 (64) or SHA512 (128 hex characters)" >&2
        exit 2
        ;;
esac
if ! echo "${expected}  ${output}" | "$sum_tool" --check --status; then
    actual="$("$sum_tool" "$output" | cut -d ' ' -f 1)"
    echo "checksum mismatch for ${url}" >&2
    echo "  expected ${expected}" >&2
    echo "  actual   ${actual}" >&2
    rm -f "$output"
    exit 1
fi
