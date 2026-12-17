#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# fuji_http_run.sh - the card's HTTP and HTTPS client (src/lisa/fuji_http.c) tested on a PC (15 December
# 2026): a TAP interface of its own with the PC's end at 198.18.85.1 (a range kept for tests, and private
# to the client) and 203.0.113.1 (an address the client takes as public), https_peer.py's servers there
# (DHCP, names, HTTP and HTTPS), a test CA and a rogue one made with openssl, and t_fuji_http (the card's
# host objects with a port of its own) running the requests.
#
#   sh tests/lisa/fuji_http_run.sh [-v]     exit 0 passed, 1 failed, 77 skipped (no TAP to be had: needs
#                                           Linux, /dev/net/tun and root); from the top of Riptide's tree
#                                           or anywhere: it builds what it needs with Makefile.lisa
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
cc=${HOSTCC:-cc}
make=${MAKE:-make}
tap=lisahttp$$
tap=$(printf %s "$tap" | cut -c1-15)
work=${TMPDIR:-/tmp}/lisahttp-test.$$
for t in openssl ip; do
    command -v $t > /dev/null || { echo "fuji_http_run.sh: SKIPPED: no $t"; exit 77; }
done
# the card's objects (without port_host.o and the bundle's anchors), BearSSL's, and brssl
$make -s -C "$top" -f Makefile.lisa fuji-http-test-deps > /dev/null || { echo "fuji_http_run.sh: FAILED: the build"; exit 1; }
objs=$($make -s --no-print-directory -C "$top" -f Makefile.lisa print-fuji-http-test-objs)
brinc=$($make -s --no-print-directory -C "$top" -f Makefile.lisa print-bearssl-inc)
brssl=$top/build/lisa/brssl
mkdir -p "$work"
finish() {
    [ -n "$peer" ] && kill "$peer" 2> /dev/null
    [ -n "$made" ] && python3 "$here/tap.py" remove "$tap"
    rm -rf "$work"
}
trap 'finish' EXIT

# ---- the certificates: a test CA (the anchors), a leaf it signs (2020 to 2040), and a rogue CA's leaf ----
mkca() {    # dir subject
    mkdir -p "$work/$1"
    : > "$work/$1/index.txt"
    echo 01 > "$work/$1/serial"
    cat > "$work/$1/ca.cnf" << EOF
[ ca ]
default_ca = d
[ d ]
dir = $work/$1
database = \$dir/index.txt
new_certs_dir = \$dir
serial = \$dir/serial
default_md = sha256
policy = p
unique_subject = no
[ p ]
commonName = supplied
[ leaf ]
basicConstraints = CA:FALSE
keyUsage = digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:peer.lisa.test,DNS:pub.lisa.test,IP:198.18.85.1
EOF
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/$1/ca.key" \
        -out "$work/$1/ca.pem" -subj "/CN=$2" -days 7300 2> /dev/null
}
mkleaf() {  # ca-dir name
    openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$work/$2.key" \
        -out "$work/$2.csr" -subj "/CN=peer.lisa.test" 2> /dev/null &&
    openssl ca -batch -notext -config "$work/$1/ca.cnf" -cert "$work/$1/ca.pem" -keyfile "$work/$1/ca.key" \
        -startdate 20200101000000Z -enddate 20400101000000Z -extensions leaf -in "$work/$2.csr" \
        -out "$work/$2.pem" 2> /dev/null
}
mkca ca "Riptide test CA" && mkca rogue "Somebody else" && mkleaf ca leaf && mkleaf rogue rogue ||
    { echo "fuji_http_run.sh: FAILED: the certificates"; exit 1; }
"$brssl" ta "$work/ca/ca.pem" > "$work/ta_raw.c" 2> /dev/null &&
    python3 -I "$top/tools/lisa/mkta.py" --time 1600000000 -o "$work/ta_test.c" "$work/ta_raw.c" ||
    { echo "fuji_http_run.sh: FAILED: the test's anchors"; exit 1; }

# ---- the test program ----
(cd "$top" && $cc -std=gnu99 -O1 -g -Wall -Wextra -Wno-unused-parameter -Wno-sign-compare -Iinclude -Iinclude/rt \
    -Isrc/lisa -I"$brinc" -o "$work/t_fuji_http" "$here/t_fuji_http.c" "$work/ta_test.c" $objs) ||
    { echo "fuji_http_run.sh: FAILED: t_fuji_http did not build"; exit 1; }

# ---- the network ----
python3 "$here/tap.py" make "$tap" 198.18.85.1/24
r=$?
[ $r -eq 0 ] || { echo "fuji_http_run.sh: SKIPPED: no TAP interface could be made"; exit 77; }
made=1
ip addr add 203.0.113.1/24 dev "$tap" || { echo "fuji_http_run.sh: FAILED: the TAP's second address"; exit 1; }
python3 "$here/https_peer.py" "$tap" 198.18.85.1 203.0.113.1 198.18.85.50 "$work/peer.log" "$work" \
    2> "$work/peer.err" &
peer=$!
n=0
until grep -q ready "$work/peer.log" 2> /dev/null; do
    n=$((n + 1))
    [ $n -gt 50 ] && { echo "fuji_http_run.sh: FAILED: the test's servers did not start"; cat "$work/peer.err"; exit 1; }
    sleep 0.1
done
sleep 0.3

"$work/t_fuji_http" "$tap" "$@"
r=$?
# what the servers saw: every request said Connection: close and a Host; none of the refused ones came
failed=0
grep -q '^req ' "$work/peer.log" || { echo "fuji_http_run.sh: FAILED: the servers saw no request"; failed=1; }
if grep '^req ' "$work/peer.log" | grep -v 'close=1' | grep -q .; then
    echo "fuji_http_run.sh: FAILED: a request without Connection: close"; failed=1
fi
if grep '^req ' "$work/peer.log" | grep -q 'host= '; then
    echo "fuji_http_run.sh: FAILED: a request without Host"; failed=1
fi
if grep -q 'refused' "$work/peer.log"; then
    echo "fuji_http_run.sh: FAILED: a refused request reached the servers"; failed=1
fi
# the rogue certificate's server was reached, and the client sent it nothing once it saw the certificate
grep -q '^conn 8444' "$work/peer.log" || { echo "fuji_http_run.sh: FAILED: no connection to the rogue certificate's server"; failed=1; }
if grep -q '^req 8444' "$work/peer.log"; then
    echo "fuji_http_run.sh: FAILED: a request went to the server with the rogue certificate"; failed=1
fi
# resuming (16 December 2026): the resumes asked for the rest with a Range and the first answer's validator, at the
# final URL after a redirect; a POST cut short was not sent again
grep -q '^req 8443 GET /cut-rst/a/1 .* range=bytes=30000- if-range="lisa-1"$' "$work/peer.log" ||
    { echo "fuji_http_run.sh: FAILED: no resume with Range: bytes=30000- and If-Range: the ETag"; failed=1; }
grep -q '^req 8443 GET /cut-lm/g/1 .* range=bytes=30000- if-range=Tue,_15_Dec_2026_10:00:00_GMT$' "$work/peer.log" ||
    { echo "fuji_http_run.sh: FAILED: no resume with If-Range: the Last-Modified"; failed=1; }
grep -q '^req 8443 GET /cut-rst/h/1 .* range=bytes=30000-' "$work/peer.log" &&
    ! grep -q '^req 8443 GET /redirect-cut/h .* range=bytes' "$work/peer.log" ||
    { echo "fuji_http_run.sh: FAILED: the redirected request was not resumed at its final URL"; failed=1; }
[ "$(grep -c '^req 8443 POST /echo-cut ' "$work/peer.log")" = 1 ] ||
    { echo "fuji_http_run.sh: FAILED: a POST cut short was sent again"; failed=1; }
if grep '^req ' "$work/peer.log" | grep -v '/cut-\|/reset\|/redirect-cut\|/huge ' | grep -q 'range=bytes'; then
    echo "fuji_http_run.sh: FAILED: a Range on a request that was not resumed"; failed=1
fi
[ -s "$work/peer.err" ] && { echo "fuji_http_run.sh: the servers' errors:"; cat "$work/peer.err"; failed=1; }
if [ $r -ne 0 ] || [ $failed -ne 0 ]; then
    echo "--- the servers' log"; tail -n 60 "$work/peer.log"
    exit 1
fi
echo "fuji_http_run.sh: passed ($(grep -c '^req ' "$work/peer.log") requests served)"
exit 0
