#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# fuji_run.sh - the card's FujiNet on Serial B (src/lisa/fuji_card.c) tested on a PC (15 December 2026), through
# the block alone: fujiterm.py plays the host's kernel (Serial B's bytes, the M: operations) and drives the
# card as a process. The card is a build of its own (build/lisa-fuji) with the test's CA as its only anchor and
# FUJI_ALLOW_LOCAL (the test peer's addresses are private; the production card never allows that). The peer is
# https_peer.py on a TAP of its own.
#
#   sh tests/lisa/fuji_run.sh [-v]     exit 0 passed, 1 failed, 77 skipped (needs Linux, /dev/net/tun, root, openssl)
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "$here/../.." && pwd)
make=${MAKE:-make}
tap=lisafuji$$
tap=$(printf %s "$tap" | cut -c1-15)
work=${TMPDIR:-/tmp}/lisafuji-test.$$
for t in openssl ip; do
    command -v $t > /dev/null || { echo "fuji_run.sh: SKIPPED: no $t"; exit 77; }
done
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
    { echo "fuji_run.sh: FAILED: the certificates"; exit 1; }
cat "$work/ca/ca.pem" > "$work/anchors.pem"
# ---- the card: the test CA as its anchors, local addresses allowed ----
$make -s -C "$top" -f Makefile.lisa host BUILD=build/lisa-fuji CA_BUNDLE="$work/anchors.pem" CARD_DEFS="-DFUJI_ALLOW_LOCAL $FUJI_EXTRA_DEFS" > "$work/make.log" 2>&1 ||
    { echo "fuji_run.sh: FAILED: the card's build"; tail -n 20 "$work/make.log"; exit 1; }
card=$top/build/lisa-fuji/riptide-lisacard

# ---- the network ----
python3 "$here/tap.py" make "$tap" 198.18.85.1/24
r=$?
[ $r -eq 0 ] || { echo "fuji_run.sh: SKIPPED: no TAP interface could be made"; exit 77; }
made=1
ip addr add 203.0.113.1/24 dev "$tap" || { echo "fuji_run.sh: FAILED: the TAP's second address"; exit 1; }
python3 "$here/https_peer.py" "$tap" 198.18.85.1 203.0.113.1 198.18.85.50 "$work/peer.log" "$work" 2> "$work/peer.err" &
peer=$!
n=0
until grep -q ready "$work/peer.log" 2> /dev/null; do
    n=$((n + 1))
    [ $n -gt 50 ] && { echo "fuji_run.sh: FAILED: the test's servers did not start"; cat "$work/peer.err"; exit 1; }
    sleep 0.1
done
sleep 0.3
python3 "$here/fujiterm.py" "$card" --tap "$tap" --mac 02:4c:49:53:41:05 --log "$work/card.log" --peer-log "$work/peer.log"
r=$?
if [ $r -ne 0 ]; then
    echo "--- the card's log"; tail -n 15 "$work/card.log"
    echo "--- the servers' log"; tail -n 15 "$work/peer.log"
    exit 1
fi
# 16 December 2026: the cut answer was resumed (one line each in the card's log), and the log is quiet by default
[ "$(grep -c 'fuji_http: resuming (try ' "$work/card.log")" = 2 ] ||
    { echo "fuji_run.sh: FAILED: not two resumes in the card's log"; grep fuji_http "$work/card.log"; exit 1; }
[ "$(grep -c '^req 8443 GET /cut-rst/fujiterm/2 .* range=bytes=' "$work/peer.log")" = 2 ] ||
    { echo "fuji_run.sh: FAILED: the server did not see two requests with a Range"; exit 1; }
if grep -q '<- dev\|STATUS ->' "$work/card.log"; then
    echo "fuji_run.sh: FAILED: a line per packet in the card's log without -v"; exit 1
fi
grep -q 'OPEN ' "$work/card.log" || { echo "fuji_run.sh: FAILED: no OPEN line in the card's log"; exit 1; }
[ -s "$work/peer.err" ] && { echo "fuji_run.sh: the servers' errors:"; cat "$work/peer.err"; exit 1; }
echo "fuji_run.sh: passed"
exit 0
