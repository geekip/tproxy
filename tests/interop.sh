#!/bin/sh
# Usage: sh tests/interop.sh KIND /absolute/path/to/server
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
${CC:-cc} -std=c99 -O2 -D_GNU_SOURCE -DWITH_ANYTLS -pthread -Isrc \
    ${OPENSSL_CFLAGS:-} tests/interop_client.c src/anytls.c src/at_wire.c src/at_padding.c \
    ${OPENSSL_LIBS:--lssl -lcrypto} -o "$tmp/interop"
python3 -B tests/interop.py --client "$tmp/interop" --kind "$1" --server "$2"
