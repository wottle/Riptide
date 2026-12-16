#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# fujiterm.py - the FujiNet on Serial B (src/lisa/fuji_card.c) tested through the block alone, for
# tests/lisa/fuji_run.sh (15 December 2026). It plays the host's kernel: a version-3 block whose extension
# carries LisaTCP's exchange (unused here) and struct lisacard_serial (lisacard.h), as ltcpterm.py plays a
# LisaTCP library. It writes FujiBus frames into to_card (512 bytes a turn at most), reads the replies
# from to_lisa (to_lisa_room a turn at most), and answers the card's M: operations the way the kernel
# will: acknowledge each op the turn after it appears, keep a drive, collect the image.
#
#   fujiterm.py CARD --tap IF --mac M --log FILE --peer-log FILE --time UNIX
import argparse
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cardterm  # noqa: E402

LTCP_MAGIC, EXT_MAGIC, SERIAL_MAGIC = 0x4C544350, 0x4C544358, 0x4C535242
EXCH = 64 + 4096
SB, MEDIA = 512, 2048
SHEAD = '>IHHHHHHHHhHII'            # magic flags to_card_len room to_lisa_len seq ack op len result to_card_taken total time
BEGIN, DATA, END, EJECT, STATUS = 1, 2, 3, 4, 5
E_SIZE, E_FORMAT, E_INSERT, E_BUSY, E_NODISK = 1, 2, 3, 4, 5
MERR_INSERT = 5
DEV_N, DEV_M = 0x71, 0x6D


class Kernel(cardterm.Card):
    def __init__(self, args):
        super().__init__(args)
        self.flags = 1
        self.room = SB
        self.time = args.time
        self.tx = b''                # what the Lisa sends, not yet in a block
        self.rx = b''                # what the card sent back
        self.max_turn = 0            # most bytes the card gave in one turn
        self.max_room_seen = 0
        self.card = dict(seq=0, op=0, len=0, total=0, media=bytes(MEDIA))      # the card's fields, kept as they were
        self.ack, self.seen, self.sent_ack = 0, 0, 0
        self.result = {END: 0, BEGIN: 0, DATA: 0}
        self.disk = 0
        self.ops = []                # (op, total, data) as they came
        self.violations = []
        self.sentinel = False
        self.res = 0
        self.last_serial = b''
        self.untouched = True
        self.req_seq, self.ans_seq, self.exch = 0, 0, bytes(EXCH)
        self.ack_delay, self.hold = 0, 0
        self.cut = 0                 # turns taken by the exchange
        self.taken_log = []

    def extend(self, block):
        block = block[:4] + struct.pack('>H', 3) + block[6:]
        take = self.tx[:SB]               # the card says in to_card_taken how many it took
        self.offered = len(take)
        c = self.card
        if self.sentinel:
            to_card = b'\xAA' * SB
            head = struct.pack(SHEAD, SERIAL_MAGIC, self.flags, len(take), self.room, 0x5555, c['seq'], self.ack,
                               0x5555, 0x5555, 0, 0, 0, self.time)
            serial = head + (take or b'\xAA' * SB).ljust(SB, b'\xAA') + b'\xBB' * SB + b'\xCC' * MEDIA
            self.sent_ser = serial
        else:
            head = struct.pack(SHEAD, SERIAL_MAGIC, self.flags, len(take), self.room, 0, c['seq'], self.ack,
                               c['op'], c['len'], self.res, 0, c['total'], self.time)
            serial = head + take.ljust(SB, b'\0') + bytes(SB) + c['media']
        self.sent_ack = self.ack
        ext = struct.pack('>IHHI', EXT_MAGIC, self.req_seq, self.ans_seq, 0) + self.exch.ljust(EXCH, b'\0') + serial
        return block + ext.ljust(cardterm.ALL - cardterm.BYTES, b'\0')

    def taken(self, ext):
        _, _, ans, _ = struct.unpack('>IHHI', ext[:12])
        if ans != self.ans_seq:
            self.ans_seq = ans
            self.exch = ext[12:12 + EXCH]
        s = ext[12 + EXCH:12 + EXCH + 3104]
        self.last_serial = s
        if self.sentinel:
            self.untouched = self.untouched and s == self.sent_ser
            return
        f = struct.unpack(SHEAD, s[:32])
        self.tx = self.tx[f[10]:]
        self.taken_log.append((f[10], self.offered))
        room_len = f[4]
        n = min(room_len, SB)
        self.rx += s[32 + SB:32 + SB + n]
        self.max_turn = max(self.max_turn, room_len)
        c = self.card
        seq = f[5]
        if seq != self.seen:
            if self.sent_ack != self.seen:
                self.violations.append('op %d came while op %d was not acknowledged' % (seq, self.seen))
            op, ln, total = f[7], f[8], f[11]
            data = s[32 + 2 * SB:32 + 2 * SB + ln]
            c.update(seq=seq, op=op, len=ln, total=total, media=s[32 + 2 * SB:])
            self.ops.append((op, total, data))
            self.seen = seq
            self.answer(op)
            self.hold = self.ack_delay
            if not self.hold:
                self.ack = seq
        else:
            c.update(seq=seq, op=f[7], len=f[8], total=f[11], media=s[32 + 2 * SB:])
            if self.hold:
                self.hold -= 1
                if not self.hold:
                    self.ack = self.seen

    def answer(self, op):
        if op == STATUS:
            self.res = 1 if self.disk else 0
        elif op == EJECT:
            self.res = 0 if self.disk else E_NODISK
            self.disk = 0
        elif op == END:
            self.res = self.result[END] if self.card['total'] == 1 else 0
            if self.card['total'] == 1 and self.res == 0:
                self.disk = 1
        else:
            self.res = self.result.get(op, 0)

    def pump(self, secs, until):
        end = time.time() + secs
        while time.time() < end:
            if not self.turn():
                raise RuntimeError('the card has gone')
            if until():
                return True
            self.idle()
        return until()


def ltcp_hello(k, secs=10):
    """a LisaTCP HELLO through the extension: (result, turns it took to answer)"""
    name = b'fujiterm'
    head = struct.pack('>IHHIHhHH6I', 0x4C544350, 1, 1, 0, 1, 0, 0, len(name), 1, 0x1234, 4096, 0, 0, 0)
    k.exch = head + bytes(20) + name
    k.req_seq = (k.req_seq + 1) & 0xFFFF
    t0 = k.turns
    k.pump(secs, lambda: k.ans_seq == k.req_seq)
    if k.ans_seq != k.req_seq:
        return None, k.turns - t0
    f = struct.unpack('>IHHIHhHH', k.exch[:20])
    return (f[5] if f[0] == 0x4C544350 and f[2] == 1 else -1), k.turns - t0


def frame(dev, cmd, desc=0, params=b'', payload=b''):
    n = 6 + len(params) + len(payload)
    p = bytearray([dev, cmd, n & 255, n >> 8, 0, desc]) + params + payload
    c = 0
    for b in p:
        c += b
        c = (c >> 8) + (c & 0xFF)
    p[4] = c & 0xFF
    out = bytearray([0xC0])
    for b in p:
        out += {0xC0: b'\xDB\xDC', 0xDB: b'\xDB\xDD'}.get(b, bytes([b]))
    out.append(0xC0)
    return bytes(out)


def unframe(buf):
    """first complete frame in buf: (packet, rest) or (None, buf)"""
    i = buf.find(b'\xC0')
    if i < 0:
        return None, b''
    j = buf.find(b'\xC0', i + 1)
    if j < 0:
        return None, buf[i:]
    if j == i + 1:
        return unframe(buf[j:])
    pk, esc = bytearray(), False
    for b in buf[i + 1:j]:
        if esc:
            pk.append(0xC0 if b == 0xDC else 0xDB)
            esc = False
        elif b == 0xDB:
            esc = True
        else:
            pk.append(b)
    return bytes(pk), buf[j:]


failures = 0


def check(cond, what):
    global failures
    print(('ok    ' if cond else 'FAILED') + ' ' + what)
    sys.stdout.flush()
    if not cond:
        failures += 1


def xfer(k, dev, cmd, desc=0, params=b'', payload=b'', secs=20):
    """send a frame, return the reply packet (None if none in time)"""
    k.rx = b''
    k.tx += frame(dev, cmd, desc, params, payload)
    got = []

    def have():
        pk, rest = unframe(k.rx)
        if pk is not None:
            got.append(pk)
            k.rx = rest
        return bool(got)
    k.pump(secs, have)
    return got[0] if got else None


HUGE = bytes((i * 131 + (i >> 11)) & 255 for i in range(600000))


def n_stream(k):
    """https://peer/bundle (600,000 bytes) over N: through the block: OPEN, STATUS, READs of 256 until what STATUS
    said is read, STATUS again, until it says 0 waiting (LSTORE-FETCH.TEXT's FtStep). The kernel reads at about
    40 KB/s (a fast Lisa) and stops for a second with the card's window full: no hurried turns meanwhile."""
    k.room = SB
    pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:https://peer.lisa.test:8443/bundle\0', secs=30)
    check(pk is not None and pk[1] == 6, 'N: OPEN of https://peer/bundle (600,000 bytes) is ACKed')
    pk = xfer(k, DEV_N, 0x53, secs=5)
    first = pk
    check(pk is not None and pk[1] == 6 and pk[9] == 1 and pk[8] == 1 and 0 < (pk[6] | pk[7] << 8) <= 32767,
          'N: first STATUS: status 1, connected, %s waiting (at most the window)' % (None if pk is None else pk[6] | pk[7] << 8))
    if first is None or first[9] != 1:
        return
    hurried = []
    end = time.time() + 1.0
    while time.time() < end:
        if not k.turn():
            raise RuntimeError('the card has gone')
        hurried.append(bool(k.cflags & cardterm.C_MORE))
        k.idle()
    check(len(hurried) >= 10 and not any(hurried[-10:]),
          'window full, the Lisa not reading: no hurried turns (%d of %d turns hurried)' % (sum(hurried), len(hurried)))
    got, wait, statuses, ends, conn_ok, slow = bytearray(), first[6] | first[7] << 8, 1, 0, True, 0
    t0 = time.time()
    while True:
        while wait:
            want = min(wait, 256)
            pk = xfer(k, DEV_N, 0x52, 2, bytes([want & 255, want >> 8]), secs=5)
            if pk is None or pk[1] != 6 or len(pk) != 6 + want:
                check(False, 'N: READ %d at byte %d' % (want, len(got)))
                return
            got += pk[6:]
            wait -= want
            ahead = len(got) / 40000.0 - (time.time() - t0)
            if ahead > 0:
                time.sleep(ahead)
        ts = time.time()
        pk = xfer(k, DEV_N, 0x53, secs=5)              # Lisa Store waits 5 s for a STATUS reply
        slow = max(slow, time.time() - ts)
        statuses += 1
        if pk is None or pk[1] != 6:
            check(False, 'N: STATUS answered within 5 s at byte %d' % len(got))
            return
        wait = pk[6] | pk[7] << 8
        if wait == 0:
            ends += 1
            break
        conn_ok = conn_ok and pk[9] == 1
    check(ends == 1 and pk[9] == 136 and len(got) == 600000,
          'N: the end (136) once, after %d bytes, %d STATUSes in %.1f s (slowest STATUS %.2f s)' % (len(got), statuses, time.time() - t0, slow))
    check(bytes(got) == HUGE, 'N: the 600,000 bytes arrived byte-exact')
    check(conn_ok, 'N: every STATUS before the end said status 1')
    pk = xfer(k, DEV_N, 0x53)
    check(pk is not None and (pk[6] | pk[7] << 8) == 0 and pk[9] == 136, 'N: STATUS after the end: still 136')
    pk = xfer(k, DEV_N, 0x43)
    check(pk is not None and pk[1] == 6, 'N: CLOSE ACKed')
    # a Lisa that stops half way and CLOSEs: the request is cancelled, the next OPEN is clean
    pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:https://peer.lisa.test:8443/bundle\0', secs=30)
    pk = xfer(k, DEV_N, 0x53, secs=5)
    pk = xfer(k, DEV_N, 0x52, 2, bytes([200, 0]), secs=5)
    check(pk is not None and pk[1] == 6 and pk[6:] == HUGE[:200], 'N: a second fetch reads from its start')
    pk = xfer(k, DEV_N, 0x43)
    check(pk is not None and pk[1] == 6, 'N: CLOSE half way is ACKed')
    pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:http://peer.lisa.test:8080/hello\0')
    pk = xfer(k, DEV_N, 0x53)
    check(pk is not None and pk[6] == 6 and pk[7] == 0 and pk[9] == 1, 'N: the next answer after a CLOSE half way is its own (6 bytes)')
    pk = xfer(k, DEV_N, 0x52, 2, bytes([6, 0]))
    check(pk is not None and pk[6:] == b'hello\n', 'N: and reads "hello\\n"')
    xfer(k, DEV_N, 0x43)


def n_resume(k):
    """18 December 2026: https://peer/cut-rst/fujiterm/2 (200,000 bytes, the connection reset after 30,000 and again
    after 60,000; the card resumes each with a Range) read as Lisa Store reads it (FtStep: READs of 256 until what
    STATUS said is read, then STATUS; "0 waiting" is the end). The Lisa sees one answer, byte-exact."""
    k.room = SB
    pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:https://peer.lisa.test:8443/cut-rst/fujiterm/2\0', secs=30)
    check(pk is not None and pk[1] == 6, 'N: OPEN of https://peer/cut-rst (cut twice) is ACKed')
    got, statuses, t0, pk = bytearray(), 0, time.time(), xfer(k, DEV_N, 0x53, secs=5)
    while pk is not None and pk[1] == 6:
        statuses += 1
        wait = pk[6] | pk[7] << 8
        if wait == 0:
            break
        while wait:
            want = min(wait, 256)
            r = xfer(k, DEV_N, 0x52, 2, bytes([want & 255, want >> 8]), secs=5)
            if r is None or r[1] != 6 or len(r) != 6 + want:
                check(False, 'N: READ %d at byte %d of the resumed answer' % (want, len(got)))
                return
            got += r[6:]
            wait -= want
            ahead = len(got) / 40000.0 - (time.time() - t0)
            if ahead > 0:
                time.sleep(ahead)
        pk = xfer(k, DEV_N, 0x53, secs=5)
    check(pk is not None and pk[9] == 136 and bytes(got) == HUGE[:200000],
          'N: an answer cut twice and resumed arrives whole and byte-exact (%d bytes, %d STATUSes, then %s)' %
          (len(got), statuses, None if pk is None else pk[9]))
    xfer(k, DEV_N, 0x43)


def n_slow(k):
    """https://peer/slow (50,000 bytes, a 4.5 s pause after 40,000) read as LisaChat reads (AICHAT-BOARD.TEXT,
    PollStatus): STATUS, READ what is waiting, and "0 waiting, connected, status 1" means ask again. A STATUS held
    for bytes is answered within 3 s (the Lisa waits 5), and the card asks for no hurried turns meanwhile."""
    k.room = SB
    pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:https://peer.lisa.test:8443/slow\0', secs=30)
    check(pk is not None and pk[1] == 6, 'N: OPEN of https://peer/slow is ACKed')
    got, empty, waits, hurried_in_wait, statuses = bytearray(), 0, [], [], 0
    t0 = time.time()
    while time.time() - t0 < 30:
        k.rx = b''
        k.tx += frame(DEV_N, 0x53)
        ts, pk, flags = time.time(), None, []
        while time.time() - ts < 5:                 # the Lisa's wait for a reply
            if not k.turn():
                raise RuntimeError('the card has gone')
            if time.time() - ts > 0.5:
                flags.append(bool(k.cflags & cardterm.C_MORE))
            pk, rest = unframe(k.rx)
            if pk is not None:
                k.rx = rest
                break
            k.idle()
        statuses += 1
        if pk is None:
            check(False, 'N: a STATUS during the pause answered within 5 s')
            return
        wait = pk[6] | pk[7] << 8
        if wait == 0 and pk[9] == 1 and pk[8] == 1:
            empty += 1
            waits.append(time.time() - ts)
            hurried_in_wait += flags
            continue
        if wait == 0:
            break
        while wait:
            want = min(wait, 256)
            r = xfer(k, DEV_N, 0x52, 2, bytes([want & 255, want >> 8]), secs=5)
            if r is None or r[1] != 6:
                check(False, 'N: READ at byte %d' % len(got))
                return
            got += r[6:]
            wait -= want
    check(pk is not None and pk[9] == 136 and bytes(got) == HUGE[:50000],
          'N: /slow arrived whole and byte-exact (%d bytes, %d STATUSes), then 136' % (len(got), statuses))
    check(empty >= 1 and all(2.5 <= w <= 4.0 for w in waits),
          'N: during the pause STATUS said "0 waiting, connected, 1" after about 3 s (%s)' % ['%.2f' % w for w in waits])
    check(len(hurried_in_wait) >= 10 and not any(hurried_in_wait),
          'N: waiting for a slow server with the window empty: no hurried turns (%d of %d)' % (sum(hurried_in_wait), len(hurried_in_wait)))
    xfer(k, DEV_N, 0x43)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('card')
    ap.add_argument('--tap')
    ap.add_argument('--tap-addr')
    ap.add_argument('--mac')
    ap.add_argument('--cols', type=int, default=80)
    ap.add_argument('--rows', type=int, default=24)
    ap.add_argument('--log')
    ap.add_argument('--verbose', action='store_true')
    ap.add_argument('--peer-log')
    ap.add_argument('--time', type=int, default=int(time.time()) + 60)
    args = ap.parse_args()
    k = Kernel(args)
    try:
        # no wait for the card's DHCP (15 December 2026): the first OPEN comes before the card has a name server,
        # as Lisa Store's does when the card starts with its first byte, and waits for one (fuji_http.c, FH_NET)
        # ---- N: with a room of 3 bytes a turn ----
        k.room = 3
        url = b'N1:http://peer.lisa.test:8080/hello\0'
        pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), url)
        check(pk is not None and pk[1] == 6, 'N: OPEN of http://peer/hello is ACKed')
        pk = xfer(k, DEV_N, 0x53)
        check(pk is not None and pk[1] == 6 and pk[6] == 6 and pk[7] == 0 and pk[9] == 1, 'N: STATUS: 6 bytes, status OK')
        pk = xfer(k, DEV_N, 0x52, 2, bytes([6, 0]))
        check(pk is not None and pk[1] == 6 and pk[6:] == b'hello\n', 'N: READ returns "hello\\n" through to_lisa')
        check(k.max_turn <= 3 and k.max_turn > 0, 'never more than to_lisa_room (3) bytes a turn (most %d)' % k.max_turn)
        xfer(k, DEV_N, 0x43)
        k.room = SB
        # ---- an N: answer far bigger than the card's window (16 December 2026), read as Lisa Store reads it ----
        n_stream(k)
        n_slow(k)
        n_resume(k)
        # ---- no room for an answer (the final review, 16 December 2026): it waits, and the card asks for no
        # hurried turns meanwhile; it hurries only while it can make progress ----
        k.room = 0
        k.rx = b''
        k.tx = frame(DEV_M, 0x53)
        k.pump(5, lambda: not k.tx)
        hurried = []
        end = time.time() + 0.5
        while time.time() < end:
            if not k.turn():
                raise RuntimeError('the card has gone')
            hurried.append(bool(k.cflags & cardterm.C_MORE))
            k.idle()
        check(len(hurried) >= 10 and not any(hurried[-10:]),
              'no room: the answer waits without hurried turns (%d of %d turns hurried)' % (sum(hurried), len(hurried)))
        k.room = SB
        k.pump(5, lambda: unframe(k.rx)[0] is not None)
        pk, k.rx = unframe(k.rx)
        check(pk is not None and pk[1] == 6, 'no room: the answer comes once there is room')
        # ---- more bytes than the card can hold while it waits for an ack: none lost ----
        k.ack_delay = 20
        k.rx = b''
        k.taken_log = []
        junk = b'\x55' * 8000                    # outside a frame: the responder takes it and says nothing
        k.tx = frame(DEV_M, 0x53) + junk + frame(DEV_M, 0x53)
        replies = []

        def two():
            while True:
                pk, rest = unframe(k.rx)
                if pk is None:
                    k.rx = rest
                    break
                replies.append(pk)
                k.rx = rest
            return len(replies) >= 2
        k.pump(30, two)
        check(len(replies) == 2 and all(r[1] == 6 for r in replies), 'overfilled during a wait: both frames arrive (%d replies)' % len(replies))
        check(any(t < o for t, o in k.taken_log) and not k.tx, 'the card took less than offered in some turns; the host resent the rest')
        k.ack_delay = 0
        # ---- M: a mount ----
        mount = b'dc42\0\0https://peer.lisa.test:8443/disk.dc42\0'
        k.ops = []
        pk = xfer(k, DEV_M, 0x4D, 0, b'', mount)
        check(pk is not None and pk[1] == 6 and pk[6] == 0, 'M: MOUNT started')
        k.pump(60, lambda: sum(1 for o in k.ops if o[0] == DATA) >= 3)
        res, turns = ltcp_hello(k)
        check(res == 0 and turns <= 8, 'a LisaTCP exchange during the download is answered in %d turns (result %s)' % (turns, res))
        states = []

        def mounted():
            pk = xfer(k, DEV_M, 0x53, secs=5)
            if pk is not None and pk[1] == 6:
                states.append(pk)
                return pk[6] in (2, 3)
            return False
        k.pump(120, mounted)
        ok = states and states[-1][6] == 2
        check(ok, 'M: STATUS says mounted (disk in drive: %s)' % (states[-1][8] if states else '?'))
        ops = [o[0] for o in k.ops if o[0] != STATUS]     # STATUS ops come with the Lisa's polls
        data = [o for o in k.ops if o[0] == DATA]
        check(ops[:1] == [BEGIN] and ops[-1:] == [END] and set(ops[1:-1]) == {DATA},
              'ops: BEGIN, DATA..., END (%d ops besides STATUS)' % len(ops))
        b = [o for o in k.ops if o[0] == BEGIN]
        check(b and b[0][1] == 819284 and b[0][2].split(b'\0')[0] == b'disk.dc42', 'BEGIN: 819284 bytes, name disk.dc42')
        check(data and all(0 < len(o[2]) <= 2048 for o in data) and sum(len(o[2]) for o in data) == 819284,
              'DATA: %d chunks of at most 2048 totalling 819284' % len(data))
        e = [o for o in k.ops if o[0] == END]
        check(len(e) == 1 and e[0][1] == 1, 'END(1)')
        check(not k.violations, 'each op only after the previous one was acknowledged' + ''.join(k.violations[:1]))
        img = b''.join(o[2] for o in data)
        check(len(img) == 819284 and img[:1] == bytes([8]) and img[84 + 1000] == ((1000 * 7 + (1000 >> 9)) & 255), 'the image arrived in order')
        # ---- eject, then a mount the host refuses at END ----
        pk = xfer(k, DEV_M, 0x45)
        check(pk is not None and pk[1] == 6 and pk[6] == 0, 'M: EJECT: ejected')
        k.ops = []
        k.result[END] = E_INSERT
        pk = xfer(k, DEV_M, 0x4D, 0, b'', mount)
        check(pk is not None and pk[6] == 0, 'M: second MOUNT started')
        states = []
        k.pump(120, mounted)
        check(states and states[-1][6] == 3 and states[-1][7] == MERR_INSERT,
              'END refused (insert): STATUS reports the error (%s)' % (list(states[-1][6:9]) if states else '?'))
        # ---- the host refuses BEGIN: no END (nothing was begun); refuses a chunk: END(0) and the request stops ----
        k.result[END] = 0
        k.result[BEGIN] = E_FORMAT
        k.ops = []
        xfer(k, DEV_M, 0x4D, 0, b'', mount)
        states = []
        k.pump(60, mounted)
        o = [x[0] for x in k.ops if x[0] != STATUS]
        check(states and states[-1][6] == 3 and o == [BEGIN], 'BEGIN refused: STATUS error, no DATA, no END (%s)' % o)
        k.result[BEGIN] = 0
        k.result[DATA] = E_SIZE
        k.ops = []
        xfer(k, DEV_M, 0x4D, 0, b'', mount)
        states = []
        k.pump(60, mounted)
        o = [(x[0], x[1]) for x in k.ops if x[0] != STATUS]
        check(states and states[-1][6] == 3 and [x[0] for x in o] == [BEGIN, DATA, END] and o[-1][1] == 0,
              'a chunk refused: BEGIN, DATA, END(0), the request is cancelled (%s)' % o)
        k.result[DATA] = 0
        k.pump(1, lambda: False)
        n = len(k.ops)
        k.pump(2, lambda: False)
        check(len([x for x in k.ops if x[0] == DATA]) == 1, 'no DATA after the cancel')
        pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), url)
        check(pk is not None and pk[1] == 6, 'N: OPEN works after the cancel')
        xfer(k, DEV_N, 0x43)
        # ---- the host switches the FujiNet off in the middle of a mount ----
        k.result.update({END: 0, BEGIN: 0, DATA: 0})
        k.ops = []
        xfer(k, DEV_M, 0x4D, 0, b'', mount)
        k.pump(60, lambda: sum(1 for o in k.ops if o[0] == DATA) >= 3)
        n_ops = len(k.ops)
        k.flags = 0
        k.sentinel = True
        k.pump(2, lambda: False)
        check(k.untouched, 'switched off mid-mount: the card writes nothing more to the serial area')
        k.sentinel = False
        k.untouched = True
        k.flags = 1
        k.rx = b''
        k.pump(3, lambda: False)
        check(len(k.ops) == n_ops, 'switched off mid-mount: the download was cancelled (no more ops after switching on again)')
        pk = xfer(k, DEV_N, 0x4F, 2, bytes([4, 0]), url)
        check(pk is not None and pk[1] == 6, 'N: OPEN works after the switch-off')
        xfer(k, DEV_N, 0x43)
        # ---- host_flags 0: nothing read, nothing written ----
        k.rx = b''
        k.flags = 0
        k.sentinel = True
        k.tx = frame(DEV_N, 0x4F, 2, bytes([4, 0]), b'N1:http://peer.lisa.test:8080/hello?off\0')
        k.pump(1.5, lambda: False)
        check(k.untouched, 'host_flags 0: the block comes back as it was sent')
        k.sentinel = False
        k.tx = b''
        k.flags = 1
        k.pump(1.5, lambda: False)
        check(k.rx == b'', 'host_flags 0: the frame was not read (no reply later)')
    finally:
        k.close()
    if args.peer_log:
        log = open(args.peer_log).read()
        check('?off' not in log, 'host_flags 0: the peer saw no request for it')
    return 1 if failures else 0


if __name__ == '__main__':
    sys.exit(main())
