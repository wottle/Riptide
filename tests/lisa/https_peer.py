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
#                      /huge             2 MiB (HUGE), with Content-Length; its reader may pause for a minute
#                      /huge-chunked     the same, chunked in pieces of up to 64 KiB
#                      /huge-close       the same, to the connection's close (close_notify over TLS)
#                      /bundle           HUGE's first 600,000 bytes, with Content-Length (an install bundle's size)
#                      /slow             HUGE's first 50,000 bytes, with Content-Length: 40,000, a 4.5 s pause, the rest
#                      /reset            Content-Length: 50,000, 20,000 of them, then the connection reset (an RST)
#                      /echo             (POST) the body back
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


def send_head(c, code, reason, headers):
    c.sendall(('HTTP/1.1 %d %s\r\n' % (code, reason) + ''.join('%s: %s\r\n' % h for h in headers) + '\r\n').encode())


def answer(c, method, path, body):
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
            send_head(c, 200, 'OK', [('Content-Length', str(len(HUGE))), ('Connection', 'close')])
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
    elif path == '/reset':                             # 17 December 2026: an answer cut short by an RST mid-body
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


def conn(c, path, tls, port):
    testpeer.log(path, 'conn %d' % port)
    data = b''
    try:
        try:
            c.settimeout(20)
            if tls:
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
        testpeer.log(path, 'req %d %s %s host=%s close=%d len=%d' % (
            port, method, target, hdr.get('host', ''), hdr.get('connection', '').lower() == 'close', len(body)))
        answer(c, method, target, body)
        if tls and target not in ('/close-abrupt', '/reset'):   # TCP closed with no close_notify (/reset: an RST)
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
               for a, p, t in ((addr, 8080, None), (pub, 8080, None), (addr, 8443, good), (pub, 8443, good),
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
