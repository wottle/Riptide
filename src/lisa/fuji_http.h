/*
 * Riptide - the Lisa's network card: an HTTP and HTTPS client for the card's FujiNet (fujibus.c is the
 * responder that asks for it; fuji_card.c joins the two).
 *
 * Backstory (15 December 2026). The owner asked for a FujiNet on the Lisa's Serial B that the card
 * carries in software: the Lisa's programs fetch web pages and mount disk images by URL through it.
 * The responder asks its host for one request at a time and takes the answer's body as it comes;
 * this is that host's side, on Riptide's own DNS and TCP, with BearSSL for TLS (deps/bearssl-0.6,
 * tools/lisa/get-bearssl.sh). Like LisaTCP's provider (ltcp_prov.c) it never waits: fuji_http_poll()
 * does what it can and returns, and is called every card turn.
 *
 *   - one request at a time; HTTP/1.1 with Connection: close;
 *   - the body as Content-Length says, chunked, or to the connection's close (over TLS only a
 *     close_notify ends it: a bare close is a body cut short, NOCONN);
 *   - up to 5 redirects (301, 302, 303, 307, 308), to https only;
 *   - no local or private address, as the responder's rules have it (fujibus_addr_is_local, for each
 *     address a name resolves to, and fujibus_host_is_local for each redirect's host), unless the
 *     test build allows it (fuji_http_allow_local);
 *   - the certificate checked against the anchors made from a CA bundle at build time (fuji_ta.c,
 *     tools/lisa/mkta.py), at the time Riptide's clock says, else the host's (fuji_http_set_time),
 *     and never earlier than the anchors were made.
 *
 * What on_done is told is the responder's FUJI_ST_*: OK for a 2xx answer (its body came through
 * on_body), NOTFOUND for 404 and 410 (no body), NOCONN for everything else (no connection, a bad
 * certificate, a refused address, a redirect too many, any other status, a body cut short).
 *
 * A body cut short is resumed first when it can be (16 December 2026): a GET whose (final) answer was 200 with a
 * Content-Length, cut by an RST, a close (without close_notify, or before the length's end), a TLS error mid-body
 * (not a certificate or an alert) or 8 s with nothing received while there is room, is asked for again from where
 * it stopped (Range, If-Range with the first answer's strong ETag or its Last-Modified) after 0.1, 1 and 2 s,
 * three tries at most (a failed reconnect is one); only a 206 with exactly the rest of the same body
 * (Content-Range, Content-Length, the same ETag) is taken, and on_body sees one continuous body. A POST, a
 * chunked body, a body to the close, any other answer to the resume: NOCONN as before. Each resume is one WARN
 * line in the card's log ("fuji_http: resuming (try N of 3) after: <why>; ...").
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_LISA_FUJI_HTTP_H
#define RT_LISA_FUJI_HTTP_H
#include <stddef.h>
#include <stdint.h>

#define FUJI_HTTP_URL_MAX 512                   /* a URL, the first or a redirect's */

struct fuji_http_x;                             /* fuji_http.c's: the buffers, only while a request runs */

struct fuji_http {
	int state;                                  /* FH_*, fuji_http.c's; 0 idle */
	unsigned gen;                               /* one more at each request's end */
	void (*on_body)(void *ctx, const uint8_t *p, size_t n);
	void (*on_done)(void *ctx, int status);
	void *ctx;
	struct fuji_http_x *x;
};

/* Start a request: method "GET", "POST", "PUT", "DELETE" or "HEAD", an http:// or https:// URL, a body of
   len bytes (copied; NULL and 0 for none). 0: started, and on_done will be called exactly once (from a
   later fuji_http_poll, never from here) unless fuji_http_cancel comes first; -1: not started (busy, a
   URL that cannot be read, no memory), and no callback comes. The struct is the caller's, zeroed before
   its first use. */
int  fuji_http_start(struct fuji_http *h, const char *method, const char *url, const uint8_t *body, size_t len,
                     void (*on_body)(void *ctx, const uint8_t *p, size_t n), void (*on_done)(void *ctx, int status),
                     void *ctx);
/* Does what can be done without waiting: call it every card turn. on_body and on_done are called from
   here; either may cancel the request or (on_done) start the next. */
void fuji_http_poll(struct fuji_http *h);
/* fuji_http_poll with a delivery limit (16 December 2026): on_body is given at most max bytes in all during
   this call. What it cannot take stays with the connection: over TLS in BearSSL's record buffer (not
   acknowledged), over plain TCP in the socket (no more is received than the limit, besides a receive
   buffer's leftovers of the head or a chunk's framing), so the TCP window closes and the server waits.
   While the body is held back like this the idle limit does not run; held back for 3 minutes with nothing
   delivered (no room in any poll: nobody reads), the request ends NOCONN. fuji_http_poll(h) is
   fuji_http_poll_max(h, (size_t)-1). */
void fuji_http_poll_max(struct fuji_http *h, size_t max);
/* 1 while a request runs (until its on_done has been called). */
int  fuji_http_busy(const struct fuji_http *h);
/* The request ends at once and quietly: no more on_body or on_done for it. Safe when idle or done. */
void fuji_http_cancel(struct fuji_http *h);
/* The time (Unix seconds, UTC) for certificate checks while Riptide's own clock is not set; 0 forgets it. */
void fuji_http_set_time(uint32_t unix_seconds);
/* Tests only: how long the body may be held back for room before the request ends NOCONN (fix round 1: a Lisa
   that stops reading and never closes must not keep the pool's memory for ever); 0 = the usual 3 minutes. */
void fuji_http_set_hold_limit(uint32_t ms);
/* Tests only: let requests reach local and private addresses (off unless called). */
void fuji_http_allow_local(int on);

#endif
