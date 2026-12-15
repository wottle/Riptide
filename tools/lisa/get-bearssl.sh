#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-only
#
# get-bearssl.sh - download BearSSL 0.6 (Thomas Pornin's TLS library, MIT licence) into deps/bearssl-0.6,
# for the Lisa card's HTTPS client (src/lisa/fuji_http.c, Makefile.lisa). It is not kept in the
# repository: the archive is checked against the SHA-256 Aurora68's browser is built with
# (Aurora68's mac/browser/tools/fetch-deps.sh), and one that differs is refused. 15 December 2026.
#
#   sh tools/lisa/get-bearssl.sh          from the top of Riptide's tree; DEPS=dir puts it elsewhere
#                                         (Makefile.lisa's BEARSSL= must then say where)
set -eu
cd "$(dirname "$0")/../.."
DEPS=${DEPS:-deps}
url=https://bearssl.org/bearssl-0.6.tar.gz
sum=6705bba1714961b41a728dfc5debbe348d2966c117649392f8c8139efc83ff14
file=$DEPS/archives/bearssl-0.6.tar.gz
if [ -d "$DEPS/bearssl-0.6" ]; then
	echo "have $DEPS/bearssl-0.6"
	exit 0
fi
mkdir -p "$DEPS/archives"
if [ ! -f "$file" ]; then
	curl -fL --retry 3 -o "$file.part" "$url"
	mv "$file.part" "$file"
fi
if ! echo "$sum  $file" | sha256sum -c --quiet -; then
	echo "get-bearssl.sh: $file is not the expected archive (its SHA-256 differs); left in place, not unpacked" >&2
	exit 1
fi
tar -xzf "$file" -C "$DEPS"
echo "unpacked $DEPS/bearssl-0.6"
