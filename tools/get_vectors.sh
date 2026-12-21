#!/bin/bash
# Downloads the page with the test vectors of discv5's packets, which has no license and so
# isn't in this repository:
#
#     tools/get_vectors.sh
#
# It goes to build/discv5-wire-test-vectors.md. The tests run this by themselves if the page
# isn't there.
set -euo pipefail
cd "$(dirname "$0")/.."
commit=9a2eb4d5b9f652063eb28e55753fb877a311e07d
hash=dbcb81f70bc963cad2d5b28fd7ef99e0c4b4ce4d03497f7c75d63ef752115170
name=discv5-wire-test-vectors.md
mkdir -p build
part=$(mktemp build/vectors.XXXXXX)
trap 'rm -f "$part"' EXIT
curl -sSfL -o "$part" \
    "https://raw.githubusercontent.com/ethereum/devp2p/$commit/discovery/discv5/$name"
found=$(if command -v sha256sum > /dev/null; then sha256sum "$part"; else shasum -a 256 "$part"; fi)
if [ "${found%% *}" != "$hash" ]; then
    echo "$name has another hash than expected: ${found%% *}" >&2
    exit 1
fi
mv "$part" "build/$name"
