#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export LC_ALL=C
temp=$(mktemp -d "${TMPDIR:-/tmp}/tproxy-check.XXXXXX")
trap 'rm -rf "$temp"' EXIT
trap 'exit 1' INT TERM
cc=${CC:-cc}
flags="-std=c99 -D_GNU_SOURCE -DXXH_INLINE_ALL -Ixxhash -Isrc -pthread -Wall -Wextra -O1 -g"
if [ "${SAN:-0}" = 1 ]; then
    flags="$flags -fsanitize=address,undefined -fno-omit-frame-pointer"
fi
libs=
doh=
if [ "${DOH:-0}" = 1 ]; then
    flags="$flags -DND_WITH_DOH ${CURL_CFLAGS:-}"
    libs="${CURL_LIBS:--lcurl}"
    doh=--doh
fi

"$cc" $flags tests/dns_test.c src/nd_wire.c src/fakedns.c -o "$temp/dns"
"$temp/dns"
"$cc" $flags tests/upstream.c src/nd_wire.c $libs -o "$temp/upstream"
"$temp/upstream"
"$cc" $flags tests/dns_driver.c src/nd_dns.c src/nd_wire.c src/nd_upstream.c $libs -o "$temp/driver"
if "$temp/driver" 127.0.0.1:5353 tcp://127.0.0.1:5353 /dev/null 0 </dev/null; then
    echo 'accepted recursive upstream' >&2
    exit 1
fi
python3 -B tests/ipset_test.py
sh -n padavan/tproxy.sh
python3 -B tests/router_test.py
if [ "${ANYTLS:-1}" = 1 ]; then
    flags="$flags -DWITH_ANYTLS ${OPENSSL_CFLAGS:-}"
    ssl="${OPENSSL_LIBS:--lssl -lcrypto}"
    "$cc" $flags tests/at_wire_test.c src/at_wire.c src/at_padding.c $ssl -o "$temp/at-wire"
    "$temp/at-wire"
    "$cc" $flags -DAT_TESTING tests/at_client.c src/anytls.c src/at_wire.c src/at_padding.c $ssl -o "$temp/at-client"
    python3 -B tests/anytls_test.py "$temp/at-client"
fi
if [ "${NETWORK:-0}" = 1 ]; then
    python3 -B tests/functional.py "$temp/driver" $doh
fi
echo 'PASS tproxy checks'
