#!/usr/bin/env python3
"""mkta.py - the certificate authorities the Lisa card's HTTPS client (src/lisa/fuji_http.c) trusts, as C:
wraps what BearSSL's `brssl ta CA-BUNDLE` prints (a static TAs[] table) as fuji_tas[], fuji_tas_n and
fuji_build_time, the time no certificate check goes below (a card whose clock was never set). Taken from
Aurora68's mac/browser/tools/mkta.py (15 December 2026). GPL-2.0-only.

    brssl ta ca-bundle > ta_raw.c
    mkta.py -o fuji_ta.c [--time UNIX] ta_raw.c
"""
import argparse
import re
import time

ap = argparse.ArgumentParser()
ap.add_argument('-o', required=True)
ap.add_argument('--time', type=int, default=0)
ap.add_argument('raw')
a = ap.parse_args()
src = open(a.raw).read()
n = re.search(r'#define TAs_NUM\s+(\d+)', src)
if not n or 'static const br_x509_trust_anchor TAs[' not in src:
    raise SystemExit('mkta.py: not brssl ta output')
src = src.replace('static const br_x509_trust_anchor TAs[', 'const br_x509_trust_anchor fuji_tas[')
src = re.sub(r'#define TAs_NUM\s+\d+\n', '', src)
t = a.time or int(time.time())
out = ['/* made by tools/lisa/mkta.py from a CA bundle: do not edit */',
       '#include <stdint.h>', '#include <stddef.h>', '#include "bearssl.h"', '', src.strip(), '',
       'const size_t fuji_tas_n = %s;' % n.group(1),
       'const uint32_t fuji_build_time = %du;' % t, '']
open(a.o, 'w').write('\n'.join(out))
