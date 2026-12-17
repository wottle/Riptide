#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
#
# https_peer.py - the other end of tests/lisa/fuji_http_run.sh (15 December 2026): web servers, plain and
# TLS, for the card's HTTP client (src/lisa/fuji_http.c), with testpeer.py's DHCP server and a name server
# that knows the test's names.
#
#   names              peer.lisa.test: ADDR (a private address, as the test network is)
#                      pub.lisa.test:  PUB (an address the client takes as public: a second one on the TAP)
#                      six.lisa.test:  fd00::1 only (IPv6, unique local)
#   port 8080          plain HTTP, on ADDR and PUB
#   port 8443          HTTPS with CERTDIR/leaf.pem (signed by the test's CA), on ADDR and PUB
#   port 8444          HTTPS with CERTDIR/rogue.pem (signed by a CA the client does not know), on ADDR
#
#   paths              /hello            "hello\n", with Content-Length
#                      /big              100,000 bytes, chunked (sizes that vary, an extension, a trailer)
#                      /close            12,000 bytes to the connection's close, without a length
#                      /close-abrupt     the same, but over TLS the connection closes without close_notify
#                      /huge             2 MiB (HUGE), with Content-Length and an ETag; its reader may pause for a minute;
#                                        a Range is honoured (206) (fix round 1), but fuji_http_run.sh fails one: no /huge
#                                        request may be resumed (16 December 2026)
#                      /huge-chunked     the same, chunked in pieces of up to 64 KiB
#                      /huge-close       the same, to the connection's close (close_notify over TLS)
#                      /bundle           HUGE's first 600,000 bytes, with Content-Length (an install bundle's size)
#                      /slow             HUGE's first 50,000 bytes, with Content-Length: 40,000, a 4.5 s pause, the rest
#                      /reset            Content-Length: 50,000, 20,000 of them, then the connection reset (an RST)
#                      /echo             (POST) the body back
#                      /echo-cut         (POST) Content-Length: the body's length, half of it, then an RST (never resumed)
#                      /cut-KIND/ID/N    16 December 2026, resuming: RBODY (200,000 bytes of HUGE) with Content-Length,
#                                        an ETag and a Last-Modified; Range: bytes=S- is honoured (206, Content-Range)
#                                        when If-Range is the validator (or absent). The first N connections for ID
#                                        send 30,000 bytes of the body and are cut: KIND rst (an RST), close (closed,
#                                        without close_notify over TLS); lm: as rst, only a Last-Modified (no ETag);
#                                        200: a Range is ignored (200, the whole body again); badrange: the 206's
#                                        Content-Range starts a byte late; etag: the 206 has another ETag
#                      /cut-KIND/ID/N/AT the same, cut after AT bytes (fix round 1); more KINDs: stall (the first N
#                                        connections stop sending, open, for 15 s), norange (a 206 without
#                                        Content-Range), weak (a weak ETag and no Last-Modified: never resumed),
#                                        mid (on port 8445: the cut falls in the middle of a TLS record)
#   port 8445          (fix round 1) HTTPS as 8443, with the TLS done by hand (ssl.MemoryBIO), so that a cut can
#                      fall in the middle of a record
#                      /redirect-cut/ID  302 to /cut-rst/ID/1
#                      /missing          404, with a body the client must not hand on
#                      /redirect         302 to https://peer.lisa.test:8443/hello
#                      /redirect-rel     301 to /hello
#                      /redirect-http    302 to http://peer.lisa.test:8080/hello (not https: refused)
#                      /redirect-ten     302 to https://10.0.0.1:8443/hello (a private literal)
#                      /see-other        303 to /hello (a POST becomes a GET)
#                      /loop             302 to /loop, for ever
#
#   https_peer.py IFNAME ADDR PUB LEASE LOG CERTDIR      runs until killed; LOG gets a line per connection,
#                      "conn PORT", and one per request read, "req PORT METHOD PATH host=HOST close=0|1 len=N"
import os
import ssl
import socket
import struct
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import testpeer    # noqa: E402

BIG = bytes((i * 31 + (i >> 8)) & 255 for i in range(100000))
CLOSE_BODY = b'closed body\n' * 1000
HUGE = bytes((i * 131 + (i >> 11)) & 255 for i in range(2 * 1024 * 1024))


def make_dc42():
    """/disk.dc42: a Disk Copy 4.2 image of 800 KiB (819,284 bytes with its 84-byte header)"""
    h = bytes([8]) + b'Test disk'.ljust(63, b'\0') + (819200).to_bytes(4, 'big') + bytes(4) + bytes(8) + b'\x02\x22\x01\x00'
    return h + bytes((i * 7 + (i >> 9)) & 255 for i in range(819200))


DC42 = make_dc42()


RBODY = HUGE[:200000]
ETAG, LMOD = '"lisa-1"', 'Tue, 15 Dec 2026 10:00:00 GMT'
cuts_seen = {}
cuts_lock = threading.Lock()


def send_head(c, code, reason, headers):
    c.sendall(('HTTP/1.1 %d %s\r\n' % (code, reason) + ''.join('%s: %s\r\n' % h for h in headers) + '\r\n').encode())


def cut(c, how):
    """the connection cut mid-body: an RST, or closed (over TLS without close_notify); True: no close_notify"""
    time.sleep(0.3)                                    # the client reads what came before the cut
    if how != 'close':
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    return True


def ranged(c, path, hdr):
    """/cut-KIND/ID/N (16 December 2026): True if the connection was cut"""
    parts = path.split('/')
    kind, key = parts[1][4:], parts[2]
    limit = int(parts[3]) if len(parts) > 3 else 1
    at = int(parts[4]) if len(parts) > 4 else 30000
    with cuts_lock:
        n = cuts_seen.get(key, 0)
        cuts_seen[key] = n + 1
    etag = None if kind == 'lm' else ('"lisa-2"' if kind == 'etag' and n else 'W/"lisa-w"' if kind == 'weak' else ETAG)
    lmod = None if kind == 'weak' else LMOD
    rng, ifr, start = hdr.get('range', ''), hdr.get('if-range'), 0
    if rng.startswith('bytes=') and rng.endswith('-') and kind != '200':
        if kind == 'etag' or ifr is None or ifr == (etag or LMOD):
            start = int(rng[6:-1])
    total = len(RBODY)
    heads = [('Content-Length', str(total - start)), ('Accept-Ranges', 'bytes'), ('Connection', 'close')] + \
        ([('ETag', etag)] if etag else []) + ([('Last-Modified', lmod)] if lmod else [])
    if start and kind == 'norange':
        send_head(c, 206, 'Partial Content', heads)
    elif start:
        first = start + 1 if kind == 'badrange' else start
        send_head(c, 206, 'Partial Content', heads + [('Content-Range', 'bytes %d-%d/%d' % (first, total - 1, total))])
    else:
        send_head(c, 200, 'OK', heads)
    c.settimeout(120)                                  # the client may read slowly (a window)
    if n < limit:
        if kind == 'stall':                            # WiFi gone: no RST, no close, nothing
            c.sendall(RBODY[start:start + at])
            time.sleep(15)
            return True
        if kind == 'mid' and hasattr(c, 'send_cut'):
            c.send_cut(RBODY[start:start + at])
        else:
            c.sendall(RBODY[start:start + at])
        return cut(c, 'close' if kind == 'close' else 'rst')
    c.sendall(RBODY[start:])
    return False


def answer(c, method, path, body, hdr):
    """True if the connection ends without close_notify (an abrupt close, or an RST)"""
    if path.startswith('/cut-'):
        return ranged(c, path, hdr)
    if path.startswith('/redirect-cut/'):
        send_head(c, 302, 'Found', [('Location', '/cut-rst/%s/1' % path.split('/')[2]), ('Content-Length', '0'),
                                    ('Connection', 'close')])
        return False
    if path == '/huge' and hdr.get('range', '').startswith('bytes='):
        # fix round 1: a Range honoured, as a real server would (the client resumes a body that stalls for 8 s).
        # 16 December 2026: the silence seen here after a long pause was Riptide's TCP dropping segments inside its
        # own window (fixed); fuji_http_run.sh now fails any Range on /huge, so a stall shows
        start = int(hdr['range'][6:].rstrip('-'))
        c.settimeout(120)
        send_head(c, 206, 'Partial Content', [('Content-Length', str(len(HUGE) - start)), ('ETag', ETAG),
                                              ('Content-Range', 'bytes %d-%d/%d' % (start, len(HUGE) - 1, len(HUGE))),
                                              ('Connection', 'close')])
        c.sendall(HUGE[start:])
        return False
    if path == '/echo-cut':
        send_head(c, 200, 'OK', [('Content-Length', str(len(body))), ('Connection', 'close')])
        c.sendall(body[:len(body) // 2])
        return cut(c, 'rst')
    if path in ('/close-abrupt', '/reset'):
        answer_old(c, method, path, body)
        return True
    answer_old(c, method, path, body)
    return False


def answer_old(c, method, path, body):
    if path.startswith('/hello'):
        send_head(c, 200, 'OK', [('Content-Type', 'text/plain'), ('Content-Length', '6'), ('Connection', 'close')])
        if method != 'HEAD':
            c.sendall(b'hello\n')
    elif path == '/big':
        send_head(c, 200, 'OK', [('Transfer-Encoding', 'chunked'), ('Connection', 'close')])
        at, k = 0, 1
        while at < len(BIG):
            n = min(len(BIG) - at, (k * 2654435761) % 5000 + 1)
            ext = ';x=1' if k % 3 == 0 else ''
            c.sendall(b'%x%s\r\n' % (n, ext.encode()) + BIG[at:at + n] + b'\r\n')
            at += n
            k += 1
        c.sendall(b'0\r\nX-Trailer: yes\r\n\r\n')
    elif path == '/disk.dc42':
        send_head(c, 200, 'OK', [('Content-Length', str(len(DC42))), ('Connection', 'close')])
        try:
            c.sendall(DC42)
        except OSError:
            pass
    elif path == '/slow':
        c.settimeout(120)
        send_head(c, 200, 'OK', [('Content-Length', '50000'), ('Connection', 'close')])
        c.sendall(HUGE[:40000])
        time.sleep(4.5)
        c.sendall(HUGE[40000:50000])
    elif path == '/bundle':
        c.settimeout(120)
        send_head(c, 200, 'OK', [('Content-Length', '600000'), ('Connection', 'close')])
        c.sendall(HUGE[:600000])
    elif path in ('/huge', '/huge-chunked', '/huge-close'):
        c.settimeout(120)                              # the client may stop reading for a while (its window full)
        if path == '/huge':
            send_head(c, 200, 'OK', [('Content-Length', str(len(HUGE))), ('ETag', ETAG), ('Connection', 'close')])
            c.sendall(HUGE)
        elif path == '/huge-chunked':
            send_head(c, 200, 'OK', [('Transfer-Encoding', 'chunked'), ('Connection', 'close')])
            at, k = 0, 1
            while at < len(HUGE):
                n = min(len(HUGE) - at, (k * 2654435761) % 65536 + 1)
                c.sendall(b'%x\r\n' % n + HUGE[at:at + n] + b'\r\n')
                at += n
                k += 1
            c.sendall(b'0\r\n\r\n')
        else:
            c.sendall(b'HTTP/1.0 200 OK\r\nContent-Type: application/octet-stream\r\n\r\n' + HUGE)
    elif path in ('/close', '/close-abrupt'):
        c.sendall(b'HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n' + CLOSE_BODY)
    elif path == '/reset':                             # 16 December 2026: an answer cut short by an RST mid-body
        send_head(c, 200, 'OK', [('Content-Length', '50000'), ('Connection', 'close')])
        c.sendall(HUGE[:20000])
        time.sleep(0.5)
        c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack('ii', 1, 0))
    elif path == '/echo':
        send_head(c, 200, 'OK', [('Content-Length', str(len(body))), ('Connection', 'close')])
        c.sendall(body)
    elif path == '/missing':
        send_head(c, 404, 'Not Found', [('Content-Length', '9'), ('Connection', 'close')])
        c.sendall(b'not here\n')
    else:
        where = {'/redirect': (302, 'https://peer.lisa.test:8443/hello'), '/redirect-rel': (301, '/hello'),
                 '/redirect-http': (302, 'http://peer.lisa.test:8080/hello'),
                 '/redirect-ten': (302, 'https://10.0.0.1:8443/hello'), '/see-other': (303, '/hello'),
                 '/loop': (302, '/loop')}.get(path)
        if where:
            send_head(c, where[0], 'Moved', [('Location', where[1]), ('Content-Length', '0'), ('Connection', 'close')])
        else:
            send_head(c, 500, 'No Such Test', [('Content-Length', '0'), ('Connection', 'close')])


class BioConn:
    """TLS by hand (fix round 1): the records are ours to send, so that a cut can fall in the middle of one"""
    def __init__(self, sock, ctx):
        self.s, self.inc, self.out = sock, ssl.MemoryBIO(), ssl.MemoryBIO()
        self.o = ctx.wrap_bio(self.inc, self.out, server_side=True)
        while True:
            try:
                self.o.do_handshake()
                break
            except ssl.SSLWantReadError:
                self.flush()
                if not self.fill():
                    raise OSError('closed in the handshake')
        self.flush()

    def fill(self):
        d = self.s.recv(65536)
        if d:
            self.inc.write(d)
        return bool(d)

    def flush(self):
        d = self.out.read()
        if d:
            self.s.sendall(d)

    def recv(self, n):
        while True:
            try:
                return self.o.read(n)
            except ssl.SSLWantReadError:
                self.flush()
                if not self.fill():
                    return b''
            except ssl.SSLZeroReturnError:
                return b''

    def sendall(self, data):
        while data:
            k = self.o.write(data)
            data = data[k:]
        self.flush()

    def send_cut(self, data):
        """data's records, all but the last 100 bytes of them: the last record is cut in its middle"""
        while data:
            k = self.o.write(data)
            data = data[k:]
        d = self.out.read()
        self.s.sendall(d[:-100])

    def unwrap(self):
        try:
            self.o.unwrap()
        except ssl.SSLError:
            pass
        self.flush()

    def settimeout(self, t):
        self.s.settimeout(t)

    def setsockopt(self, *a):
        self.s.setsockopt(*a)

    def close(self):
        self.s.close()


def conn(c, path, tls, port):
    testpeer.log(path, 'conn %d' % port)
    data = b''
    try:
        try:
            c.settimeout(20)
            if tls and port == 8445:
                c = BioConn(c, tls)
            elif tls:
                c = tls.wrap_socket(c, server_side=True)
            while b'\r\n\r\n' not in data:
                d = c.recv(4096)
                if not d:
                    break
                data += d
        except (ssl.SSLError, OSError):
            pass
        if b'\r\n\r\n' not in data:
            return
        head, body = data.split(b'\r\n\r\n', 1)
        lines = head.decode('latin-1').split('\r\n')
        method, target = lines[0].split(' ')[:2]
        hdr = {}
        for line in lines[1:]:
            k, _, v = line.partition(':')
            hdr[k.strip().lower()] = v.strip()
        n = int(hdr.get('content-length', '0'))
        while len(body) < n:
            d = c.recv(65536)
            if not d:
                break
            body += d
        testpeer.log(path, 'req %d %s %s host=%s close=%d len=%d range=%s if-range=%s' % (
            port, method, target, hdr.get('host', ''), hdr.get('connection', '').lower() == 'close', len(body),
            hdr.get('range', '-'), hdr.get('if-range', '-').replace(' ', '_')))
        abrupt = answer(c, method, target, body, hdr)
        if tls and not abrupt:                         # else TCP closed with no close_notify (or an RST)
            try:
                c.unwrap()
            except (ssl.SSLError, OSError):
                pass
    except OSError:
        pass
    finally:
        c.close()


def serve(addr, port, path, tls):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, port))
    s.listen(8)
    while True:
        c, _ = s.accept()
        threading.Thread(target=conn, args=(c, path, tls, port), daemon=True).start()


def tls_context(certdir, name):
    t = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    t.load_cert_chain(os.path.join(certdir, name + '.pem'), os.path.join(certdir, name + '.key'))
    return t


def main(argv):
    if len(argv) != 7:
        sys.stderr.write('usage: https_peer.py IFNAME ADDR PUB LEASE LOG CERTDIR\n')
        return 2
    ifname, addr, pub, lease, path, certdir = argv[1:]
    open(path, 'w').close()
    good, rogue = tls_context(certdir, 'leaf'), tls_context(certdir, 'rogue')
    names = {'peer.lisa.test': ([addr], []), 'pub.lisa.test': ([pub], []), 'six.lisa.test': ([], ['fd00::1'])}
    threads = [threading.Thread(target=serve, args=(a, p, path, t), daemon=True)
               for a, p, t in ((addr, 8080, None), (pub, 8080, None), (addr, 8443, good), (pub, 8443, good), (addr, 8445, good),
                               (addr, 8444, rogue))]
    threads += [threading.Thread(target=testpeer.dns, args=(addr, names), daemon=True),
                threading.Thread(target=testpeer.dhcp, args=(ifname, addr, lease, path), daemon=True)]
    for t in threads:
        t.start()
    testpeer.log(path, 'ready')
    for t in threads:
        t.join()
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
