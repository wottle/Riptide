/*
 * t_fuji_http.c - the card's HTTP and HTTPS client (src/lisa/fuji_http.c) against tests/lisa/https_peer.py,
 * through the card as it runs (15 December 2026).
 *
 * This is the card's process (build/lisa's host objects) with a port of its own in port_host.c's place:
 * the frames go straight to and from a TAP interface that tests/lisa/fuji_http_run.sh made, and the tests
 * run in the card's first turn, calling fuji_http_poll() and then card_turn() as the card's FujiNet will
 * every turn. The certificates are checked against the test's CA (the anchors fuji_http_run.sh made).
 *
 *   t_fuji_http TAPNAME [-v]          exit 0 if every check passed
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "fuji_http.h"
#include "fujibus.h"
#include "rt/rt_stats.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <time.h>
#include <sys/ioctl.h>

#define TUNSETIFF 0x400454CAu
#define IFF_TAP   0x0002
#define IFF_NO_PI 0x1000

static union { struct lisacard_block b; u8 all[LISACARD_FILES_BYTES]; } block;
static int tap = -1, verbose, depth, failures, checks;
static u8 pending[2048];
static int pending_len;
static const u8 mac[6] = { 0x02, 0x4c, 0x49, 0x53, 0x41, 0x05 };

/* ---- the port ---- */
static void frames_out(void)
{
	u32 n = rt_ntohs(block.b.tx_len), at = 0;
	if (n > LISACARD_FRAMES)
		n = LISACARD_FRAMES;
	while (at + 2 <= n) {
		u32 len = rt_get_be16(block.b.tx + at);
		if (at + 2 + len > n)
			break;
		if (write(tap, block.b.tx + at + 2, len) < 0 && verbose)
			perror("t_fuji_http: tap write");
		at += 2 + ((len + 1) & ~1u);
	}
	block.b.tx_len = 0;
}
static void frames_in(void)
{
	u32 at = 0;
	struct pollfd p = { tap, POLLIN, 0 };
	if (!pending_len && rt_ntohs(block.b.card_flags) == 0)
		poll(&p, 1, 1);                         /* nothing to do: a moment for the peer */
	for (;;) {
		int n = pending_len;
		if (!n) {
			n = (int)read(tap, pending, sizeof pending);
			if (n <= 0)
				break;
		}
		if (n > (int)LISACARD_FRAME_MAX) {
			pending_len = 0;
			continue;
		}
		if (at + 2 + ((n + 1) & ~1) > LISACARD_FRAMES) {
			pending_len = n;                    /* the next turn's */
			break;
		}
		rt_put_be16(block.b.rx + at, (u16)n);
		memcpy(block.b.rx + at + 2, pending, (size_t)n);
		at += 2 + (((u32)n + 1) & ~1u);
		pending_len = 0;
	}
	block.b.rx_len = rt_htons((u16)at);
	block.b.host_flags = rt_htons(LISACARD_H_NET | LISACARD_H_LINK | (pending_len ? LISACARD_H_MORE : 0));
}
static void run_tests(void);
struct lisacard_block *port_exchange(int *end)
{
	frames_out();
	if (depth == 0) {                           /* the card's first wait: the tests, turn by turn */
		depth++;
		run_tests();
		*end = 1;
		return &block.b;
	}
	frames_in();
	block.b.out_len = 0;
	return &block.b;
}
u32 port_block_bytes(void) { return LISACARD_FILES_BYTES; }
u64 port_micros(void)
{
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (u64)ts.tv_sec * 1000000u + (u64)(ts.tv_nsec / 1000);
}
static char logbuf[8192];                       /* the card's log since log_clear() (16 December 2026) */
static size_t log_len;
static void log_clear(void) { log_len = 0; logbuf[0] = 0; }
static int log_has(const char *s) { return strstr(logbuf, s) != NULL; }
void port_log(const char *line)
{
	size_t n = strlen(line);
	if (log_len + n + 2 < sizeof logbuf) {
		memcpy(logbuf + log_len, line, n);
		log_len += n;
		logbuf[log_len++] = '\n';
		logbuf[log_len] = 0;
	}
	if (verbose)
		fprintf(stderr, "riptide: %s\n", line);
}
void port_entropy(void *buf, u32 len)
{
	int fd = open("/dev/urandom", O_RDONLY);
	memset(buf, 0, len);
	if (fd >= 0) {
		if (read(fd, buf, len) < 0)
			memset(buf, 0, len);
		close(fd);
	}
}

/* ---- the tests ---- */
static struct fuji_http h;
static u8 *got;
static size_t got_len, got_room;
static int done_calls, done_status, body_calls, cancel_after_body;

/* a consumer with a window, as the card's responder (16 December 2026): fuji_http_poll_max is given its room */
static int limited;
static size_t lim_room, lim_over, win_held, win_most;

static void on_body(void *ctx, const uint8_t *p, size_t n)
{
	(void)ctx;
	body_calls++;
	if (limited) {
		if (n > lim_room)
			lim_over++;
		lim_room -= n < lim_room ? n : lim_room;
		win_held += n;
		if (win_held > win_most)
			win_most = win_held;
	}
	if (got_len + n > got_room) {
		got_room = (got_len + n) * 2;
		got = realloc(got, got_room);
	}
	memcpy(got + got_len, p, n);
	got_len += n;
	if (cancel_after_body)
		fuji_http_cancel(&h);
}
static void on_done(void *ctx, int status)
{
	(void)ctx;
	done_calls++;
	done_status = status;
}
static void check(int ok, const char *what)
{
	checks++;
	if (!ok)
		failures++;
	printf("%s %s\n", ok ? "ok  " : "FAIL", what);
	fflush(stdout);
}
static void turns_ms(u32 ms)
{
	u32 t0 = rt_now_ms();
	while (rt_now_ms() - t0 < ms) {
		fuji_http_poll(&h);
		card_turn();
	}
}
/* one request, to its end (or 60 s): the status on_done gave, or -1 if it never came */
static int fetch(const char *method, const char *url, const u8 *body, size_t len)
{
	u32 t0 = rt_now_ms();
	got_len = 0;
	done_calls = body_calls = 0;
	done_status = -1;
	if (fuji_http_start(&h, method, url, body, len, on_body, on_done, NULL) != 0) {
		printf("     %s %s: not started\n", method, url);
		return -2;
	}
	while (!done_calls && rt_now_ms() - t0 < 60000) {
		fuji_http_poll(&h);
		card_turn();
	}
	if (verbose)
		printf("     %s %s: status %d, %lu bytes, %u ms\n", method, url, done_status, (unsigned long)got_len,
		       (unsigned)(rt_now_ms() - t0));
	turns_ms(20);                               /* nothing more may come */
	return done_calls == 1 ? done_status : -1;
}
static int body_is(const void *want, size_t n) { return got_len == n && !memcmp(got, want, n); }

/* one request read through a window of `window` bytes that drains `per_ms` bytes a millisecond, after a pause of
   pause_ms (with the window full) once `pause_at` bytes have come; each poll may give no more than the room */
static int fetch_window(const char *url, size_t window, size_t per_ms, size_t pause_at, u32 pause_ms)
{
	u32 t0 = rt_now_ms(), last = t0, paused_at = 0;
	int paused = 0;
	got_len = 0;
	done_calls = body_calls = 0;
	done_status = -1;
	lim_over = win_held = win_most = 0;
	limited = 1;
	if (fuji_http_start(&h, "GET", url, NULL, 0, on_body, on_done, NULL) != 0) {
		limited = 0;
		return -2;
	}
	while (!done_calls && rt_now_ms() - t0 < 180000) {
		u32 now = rt_now_ms();
		size_t k = (size_t)(now - last) * per_ms;
		if (!paused && pause_ms && got_len >= pause_at) {
			paused = 1;
			paused_at = now;
		}
		if (paused == 1 && now - paused_at >= pause_ms)
			paused = 2;
		if (paused != 1)
			win_held -= k < win_held ? k : win_held;
		last = now;
		lim_room = window - win_held;
		fuji_http_poll_max(&h, lim_room);
		card_turn();
	}
	limited = 0;
	if (verbose)
		printf("     GET %s: status %d, %lu bytes, %u ms, most held %lu\n", url, done_status, (unsigned long)got_len,
		       (unsigned)(rt_now_ms() - t0), (unsigned long)win_most);
	turns_ms(20);
	return done_calls == 1 ? done_status : -1;
}

/* ---- resuming a GET cut short (16 December 2026) ---- */
static int log_count(const char *s)
{
	int n = 0;
	const char *p = logbuf;
	while ((p = strstr(p, s)) != NULL) {
		n++;
		p += strlen(s);
	}
	return n;
}
static const u8 *rbody;                         /* https_peer.py's RBODY: HUGE's first 200,000 bytes */
#define RBODY_LEN 200000u
static int resumed(const char *url, int resumes, int windowed)
{
	int r;
	log_clear();
	/* windowed 2: the reader stops for 3 s once 40,000 bytes have come, so that the body is held at a later cut */
	r = windowed == 2 ? fetch_window(url, 32767, 64, 40000, 3000) : windowed ? fetch_window(url, 32767, 64, 0, 0) :
	    fetch("GET", url, NULL, 0);
	if (verbose)
		printf("     %d resumes logged\n", log_count("fuji_http: resuming"));
	return r == FUJI_ST_OK && body_is(rbody, RBODY_LEN) && log_count("fuji_http: resuming") == resumes &&
	       !log_has("fuji_http: failed");
}
/* the bytes delivered when the first resume began, from its log line; 0 if there was none */
static unsigned long first_resume_at(void)
{
	const char *p = strstr(logbuf, "fuji_http: resuming (try 1 of 3) after: ");
	p = p ? strstr(p, "; ") : NULL;
	return p ? strtoul(p + 2, NULL, 10) : 0;
}
/* polls (as fetch does) until the card's log has s, or ms pass: 1 if it came */
static int poll_until_log(const char *s, u32 ms)
{
	u32 t0 = rt_now_ms();
	while (!log_has(s) && rt_now_ms() - t0 < ms) {
		fuji_http_poll(&h);
		card_turn();
	}
	return log_has(s);
}

/* fix round 1 (16 December 2026) */
static void resume_round1(void)
{
	unsigned long at;
	int r;
	/* the case that broke on the Pi: the cut far past the window while the reader is stopped, so that the body is
	   held at the cut (BearSSL's unacknowledged plaintext, plain http's receive leftovers, the socket's queue).
	   Riptide keeps what was received before an RST, so the held bytes still come, and the rest is asked for */
	check(resumed("https://peer.lisa.test:8443/cut-rst/p/1/120000", 1, 2) && first_resume_at() > 0,
	      "https, reset after 120,000 bytes while the reader had stopped (the body held): resumed, byte-exact");
	if (verbose)
		printf("     resumed at %lu\n", first_resume_at());
	check(resumed("http://peer.lisa.test:8080/cut-rst/q/1/120000", 1, 2) && first_resume_at() > 0,
	      "http, reset after 120,000 bytes while the reader had stopped (the body held): resumed, byte-exact");
	/* in the middle of a record: what BearSSL had of the last record is lost, the Range starts before it */
	check(resumed("https://peer.lisa.test:8445/cut-mid/r/1/120000", 1, 2) && (at = first_resume_at()) > 0 && at < 120000,
	      "https, reset in the middle of a TLS record after 120,000 bytes, the body held: resumed, byte-exact");
	if (verbose)
		printf("     resumed at %lu\n", first_resume_at());
	check(resumed("https://peer.lisa.test:8445/cut-mid/s/2/70000", 2, 0) && (at = first_resume_at()) > 0 && at < 70000,
	      "https, cut twice in the middle of a TLS record, a fast reader: resumed twice, byte-exact");
	/* a stall (WiFi gone: no RST, no close) is noticed after 8 s, not the idle limit's 30 */
	check(resumed("https://peer.lisa.test:8443/cut-stall/t/1", 1, 0) &&
	      log_has("after: nothing received for 8 s; 30000 body bytes delivered"),
	      "https, the server silent mid-body (no RST, no close): resumed after 8 s, byte-exact");
	check(resumed("http://peer.lisa.test:8080/cut-stall/t2/1", 1, 0), "http, the server silent mid-body: resumed after 8 s");
	/* a certificate refused on the resume's connection: no more tries */
	log_clear();
	got_len = 0;
	done_calls = body_calls = 0;
	done_status = -1;
	r = fuji_http_start(&h, "GET", "https://peer.lisa.test:8443/cut-rst/x1/1", NULL, 0, on_body, on_done, NULL);
	if (r == 0 && poll_until_log("fuji_http: resuming", 30000))
		fuji_http_set_time(2300000000u);        /* 2042: the peer's certificate ran out in 2040 */
	poll_until_log("fuji_http: failed", 30000);
	turns_ms(3000);
	fuji_http_set_time(1765000000u);
	check(done_calls == 1 && done_status == FUJI_ST_NOCONN && got_len == 30000 && log_count("fuji_http: resuming") == 1 &&
	      log_has("fuji_http: failed: TLS error 54"),
	      "the resume's certificate refused (expired): NOCONN at once, no second try");
	/* cancelled during the pause before a resume: quiet, and the next request runs */
	log_clear();
	done_calls = 0;
	r = fuji_http_start(&h, "GET", "https://peer.lisa.test:8443/cut-rst/x2/1", NULL, 0, on_body, on_done, NULL);
	if (r == 0 && poll_until_log("fuji_http: resuming", 30000))
		fuji_http_cancel(&h);
	turns_ms(3000);
	check(done_calls == 0 && !fuji_http_busy(&h), "cancelled while waiting to resume: no on_done, not busy");
	r = fetch("GET", "https://peer.lisa.test:8443/hello", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "and the next request runs");
	/* refusals */
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-norange/y/1", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 30000 && log_has("fuji_http: failed: a resume's Content-Range does not match"),
	      "a resume answered 206 without a Content-Range: NOCONN");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-weak/z/1", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 30000 && !log_has("fuji_http: resuming"),
	      "a weak ETag and no Last-Modified (nothing to check the rest by): never resumed");
}

static void resume_tests(void)
{
	int r;
	check(resumed("https://peer.lisa.test:8443/cut-rst/a/1", 1, 0) &&
	      log_has("fuji_http: resuming (try 1 of 3) after: receive failed (error ") &&
	      log_has("; 30000 body bytes delivered, 170000 to come"),
	      "https, reset (RST) after 30,000 of 200,000 bytes: resumed once with a Range, byte-exact; the log says why");
	check(resumed("http://peer.lisa.test:8080/cut-rst/b/1", 1, 0), "http, reset after 30,000 bytes: resumed once, byte-exact");
	check(resumed("https://peer.lisa.test:8443/cut-close/c/1", 1, 0) &&
	      log_has("after: closed without TLS's close_notify; 30000 body bytes delivered"),
	      "https, closed without close_notify after 30,000 bytes: resumed once, byte-exact");
	check(resumed("http://peer.lisa.test:8080/cut-close/d/1", 1, 0) &&
	      log_has("after: closed before the answer's end; 30000 body bytes delivered"),
	      "http, closed before the Content-Length's end: resumed once, byte-exact");
	check(resumed("https://peer.lisa.test:8443/cut-rst/e/2", 2, 0) && log_has("(try 2 of 3)") &&
	      log_has("; 60000 body bytes delivered, 140000 to come"), "https, cut twice: two resumes, byte-exact");
	check(resumed("http://peer.lisa.test:8080/cut-close/f/3", 3, 0), "http, cut three times (the limit): three resumes, byte-exact");
	check(resumed("https://peer.lisa.test:8443/cut-lm/g/1", 1, 0),
	      "https, only a Last-Modified (If-Range is the date; the peer answers 200 if it is wrong): resumed, byte-exact");
	check(resumed("https://peer.lisa.test:8443/redirect-cut/h", 1, 0),
	      "https, a redirect, then a cut: resumed at the final URL (the first answers another redirect), byte-exact");
	check(resumed("https://peer.lisa.test:8443/cut-rst/i/2", 2, 1),
	      "https, cut twice while read through a 32 KiB window: byte-exact, the window never overfilled");
	check(!lim_over, "  (never more than the window's room)");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-rst/j/4", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 120000 && !memcmp(got, rbody, 120000) &&
	      log_count("fuji_http: resuming") == 3 && log_has("fuji_http: failed: receive failed (error "),
	      "https, cut four times: three resumes, then NOCONN (207) with the 120,000 bytes that came");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-200/k/1", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 30000 && !memcmp(got, rbody, 30000) &&
	      log_has("fuji_http: failed: a resume was answered HTTP 200, not 206"),
	      "a resume answered 200 (the Range ignored): NOCONN, the 30,000 bytes only (no second copy)");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-badrange/l/1", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 30000 && log_has("fuji_http: failed: a resume's Content-Range does not match"),
	      "a resume answered 206 with a Content-Range a byte late: NOCONN, nothing more delivered");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/cut-etag/m/1", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 30000 && log_has("fuji_http: failed: a resume's ETag is not the first answer's"),
	      "a resume answered 206 with another ETag (the file changed): NOCONN, nothing more delivered");
	log_clear();
	r = fetch("POST", "https://peer.lisa.test:8443/echo-cut", rbody, 40000);
	check(r == FUJI_ST_NOCONN && got_len == 20000 && !log_has("fuji_http: resuming"),
	      "a POST's answer reset half way: NOCONN, never resumed");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/close-abrupt", NULL, 0);
	check(r == FUJI_ST_NOCONN && !log_has("fuji_http: resuming"), "a body to the close (no length), cut: never resumed");
	resume_round1();
}

static void run_tests(void)
{
	struct rt_dhcp_info di;
	static u8 big[100000], post[300], closed[12000], post_big[40000];
	static u8 huge[2 * 1024 * 1024];
	u32 t0 = rt_now_ms(), press0, drops0;
	size_t i;
	int r;

	for (i = 0; i < sizeof big; i++)
		big[i] = (u8)((i * 31 + (i >> 8)) & 255);
	for (i = 0; i < sizeof post; i++)
		post[i] = (u8)(i * 7 + 3);
	for (i = 0; i < sizeof post_big; i++)
		post_big[i] = (u8)(i * 13 + (i >> 9));
	for (i = 0; i < sizeof closed; i++)
		closed[i] = (u8)"closed body\n"[i % 12];
	for (i = 0; i < sizeof huge; i++)
		huge[i] = (u8)((i * 131 + (i >> 11)) & 255);
	rbody = huge;

	/* an address first, from the peer's DHCP server */
	memset(&di, 0, sizeof di);
	while (rt_now_ms() - t0 < 30000) {
		card_turn();
		if (card_nif() && rt_dhcp_get_info(card_nif(), &di) >= 0 && di.addr)
			break;
	}
	check(di.addr != 0, "the card has an address from DHCP");
	if (!di.addr)
		return;
	check(rt_wallclock() == 0, "Riptide's clock is not set (the certificate checks need the host's time)");

	fuji_http_allow_local(1);                   /* the test network is 198.18.85.0/24, a private range */
	r = fetch("GET", "http://peer.lisa.test:8080/hello", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "GET http://peer/hello: \"hello\\n\", OK");

	fuji_http_set_time(1765000000u);
	r = fetch("GET", "https://peer.lisa.test:8443/hello", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "clock unset, fuji_http_set_time(1765000000): handshake, OK");
	fuji_http_set_time(2300000000u);            /* 2042: the peer's certificate ran out in 2040 */
	r = fetch("GET", "https://peer.lisa.test:8443/hello", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "fuji_http_set_time(2042): the expired certificate is refused");
	fuji_http_set_time(1765000000u);

	r = fetch("GET", "https://peer.lisa.test:8443/big", NULL, 0);
	check(r == FUJI_ST_OK && body_is(big, sizeof big), "GET https://peer/big: 100,000 bytes chunked, exact");
	r = fetch("GET", "https://peer.lisa.test:8443/redirect", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "https://peer/redirect (302 to https://peer/hello): \"hello\\n\"");
	r = fetch("GET", "https://peer.lisa.test:8443/redirect-rel", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "a redirect to a path (301 to /hello): \"hello\\n\"");
	r = fetch("GET", "https://peer.lisa.test:8444/hello", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a certificate not signed by the anchors: NOCONN, no body");
	r = fetch("POST", "https://peer.lisa.test:8443/echo", post, sizeof post);
	check(r == FUJI_ST_OK && body_is(post, sizeof post), "POST https://peer/echo, 300 bytes: the same 300 back");
	r = fetch("POST", "https://peer.lisa.test:8443/echo", post_big, sizeof post_big);
	check(r == FUJI_ST_OK && body_is(post_big, sizeof post_big), "POST https, 40,000 bytes: the same back");
	r = fetch("POST", "http://peer.lisa.test:8080/echo", post_big, sizeof post_big);
	check(r == FUJI_ST_OK && body_is(post_big, sizeof post_big), "POST http, 40,000 bytes: the same back");
	r = fetch("POST", "https://peer.lisa.test:8443/see-other", post, sizeof post);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "POST answered 303: a GET of the new place");
	r = fetch("GET", "https://peer.lisa.test:8443/missing", NULL, 0);
	check(r == FUJI_ST_NOTFOUND && got_len == 0, "GET https://peer/missing (404): NOTFOUND, no body");
	r = fetch("GET", "https://peer.lisa.test:8443/close", NULL, 0);
	check(r == FUJI_ST_OK && body_is(closed, sizeof closed), "https, a body to the close with close_notify: 12,000 bytes, OK");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/close-abrupt", NULL, 0);
	check(r == FUJI_ST_NOCONN, "https, a body to the close without close_notify (could be cut short): NOCONN");
	/* 16 December 2026: a failed request says why in the card's log (at WARN: the Pi's kernel log has it) */
	check(log_has("fuji_http: failed: closed without TLS's close_notify; 12000 body bytes delivered") &&
	      log_has("fuji_http: tcp state "), "the log says why: closed without close_notify, 12000 bytes, the connection's state");
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/reset", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 20000 && !memcmp(got, huge, 20000),
	      "https, an answer reset (RST) after 20,000 of its 50,000 bytes: NOCONN, the 20,000 delivered first");
	/* 16 December 2026: the request is resumed first (a GET, 200, a Content-Length), but /reset ignores the Range */
	check(log_has("fuji_http: resuming (try 1 of 3) after: receive failed (error ") &&
	      log_has("; 20000 body bytes delivered, 30000 to come"), "the log says why: the receive failed (reset), 20000 of 50000");
	check(log_has("fuji_http: failed: a resume was answered HTTP 200, not 206"),
	      "/reset answers the resume's Range with 200 (the whole body again): NOCONN, nothing more delivered");
	resume_tests();
	log_clear();
	r = fetch("GET", "https://peer.lisa.test:8443/no-such-test", NULL, 0);
	check(r == FUJI_ST_NOCONN && log_has("fuji_http: failed: HTTP 500"), "an answer 500: NOCONN, and the log says HTTP 500");
	r = fetch("GET", "http://peer.lisa.test:8080/close-abrupt", NULL, 0);
	check(r == FUJI_ST_OK && body_is(closed, sizeof closed), "plain http, a body to the close: 12,000 bytes, OK");
	r = fetch("GET", "https://peer.lisa.test:8443/redirect-http", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a redirect to http://: NOCONN (https only)");
	r = fetch("GET", "https://peer.lisa.test:8443/loop", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a redirect loop: NOCONN after 5");
	r = fetch("GET", "http://nowhere.lisa.test:8080/hello", NULL, 0);
	check(r == FUJI_ST_NOCONN, "a name that does not exist: NOCONN");

	/* a delivery limit (16 December 2026): 2 MiB through a 32 KiB window, each poll giving no more than its room.
	   None of them is resumed (/huge honours a Range, but fuji_http_run.sh fails a Range on it): a stall after the
	   32 s pause, 2 runs in 4, was Riptide's TCP dropping segments inside the window it had offered once socket memory
	   reached net.inet.tcp.mem_high (the sender's retransmission timer backed off meanwhile). Nor does the card's
	   socket memory come under pressure: the connection's receive buffer is 64 KiB, not auto-tuned to 256 KB. */
	press0 = rt_tcpstat.TCPMemoryPressures;
	drops0 = rt_tcpstat.TCPMemLimitDrops + rt_tcpstat.TCPRcvQDrop;
	log_clear();
	r = fetch_window("https://peer.lisa.test:8443/huge", 32767, 2048, 300000, 32000);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "https, 2 MiB with Content-Length through a 32 KiB window, a 32 s pause (longer than the idle limit): exact");
	r = fetch_window("http://peer.lisa.test:8080/huge", 32767, 2048, 0, 0);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "http, 2 MiB with Content-Length through a 32 KiB window: exact, never more than the room");
	r = fetch_window("https://peer.lisa.test:8443/huge-chunked", 32767, 2048, 1000000, 3000);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "https, 2 MiB chunked through a 32 KiB window, a 3 s pause: exact");
	r = fetch_window("http://peer.lisa.test:8080/huge-chunked", 32767, 2048, 0, 0);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "http, 2 MiB chunked through a 32 KiB window: exact");
	r = fetch_window("https://peer.lisa.test:8443/huge-close", 32767, 2048, 500000, 3000);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "https, 2 MiB to the close (close_notify) through a 32 KiB window, a 3 s pause: exact");
	r = fetch_window("http://peer.lisa.test:8080/huge-close", 32767, 2048, 0, 0);
	check(r == FUJI_ST_OK && body_is(huge, sizeof huge) && !lim_over && win_most <= 32767,
	      "http, 2 MiB to the close through a 32 KiB window: exact");
	check(log_count("fuji_http: resuming") == 0 && rt_tcpstat.TCPMemLimitDrops + rt_tcpstat.TCPRcvQDrop == drops0,
	      "the 2 MiB bodies: none resumed, no segment dropped for memory");
	check(rt_tcpstat.TCPMemoryPressures == press0, "the 2 MiB bodies: the card's socket memory never under pressure");
	/* a reader that stops for good (a Lisa reset mid-download) does not hold the pool for ever (fix round 1): held
	   with no room for the hold limit (3 minutes; 5 s here), the request ends NOCONN */
	fuji_http_set_hold_limit(5000);
	r = fetch_window("https://peer.lisa.test:8443/huge", 32767, 2048, 300000, 60000);
	check(r == FUJI_ST_NOCONN && got_len < sizeof huge && !lim_over, "https, held with no room for the hold limit (5 s here): NOCONN");
	r = fetch_window("http://peer.lisa.test:8080/huge", 32767, 2048, 300000, 60000);
	check(r == FUJI_ST_NOCONN && got_len < sizeof huge && !lim_over, "http, held with no room for the hold limit (5 s here): NOCONN");
	/* but a slow reader that keeps reading is never cut off (fix round 2): the window is full nearly every poll, yet
	   each READ's room is delivered; 600,000 bytes at 50 bytes a ms (12 s) past a 2 s hold limit, exact */
	fuji_http_set_hold_limit(2000);
	r = fetch_window("https://peer.lisa.test:8443/bundle", 32767, 50, 0, 0);
	check(r == FUJI_ST_OK && body_is(huge, 600000) && !lim_over,
	      "https, a slow steady reader (12 s) past a 2 s hold limit: OK, exact");
	r = fetch_window("http://peer.lisa.test:8080/bundle", 32767, 50, 0, 0);
	check(r == FUJI_ST_OK && body_is(huge, 600000) && !lim_over,
	      "http, a slow steady reader (12 s) past a 2 s hold limit: OK, exact");
	fuji_http_set_hold_limit(0);
	r = fetch_window("https://peer.lisa.test:8443/close-abrupt", 4096, 64, 0, 0);
	check(r == FUJI_ST_NOCONN && !lim_over, "https, a body to the close without close_notify, through a small window: NOCONN");
	r = fetch_window("https://peer.lisa.test:8443/big", 1000, 8, 0, 0);
	check(r == FUJI_ST_OK && body_is(big, sizeof big) && !lim_over && win_most <= 1000,
	      "https, /big (chunked, a trailer) through a 1,000-byte window: exact");

	/* one at a time; cancelling is quiet */
	r = fuji_http_start(&h, "GET", "https://peer.lisa.test:8443/big", NULL, 0, on_body, on_done, NULL);
	check(r == 0 && fuji_http_busy(&h), "a request runs: busy");
	check(fuji_http_start(&h, "GET", "https://peer.lisa.test:8443/hello", NULL, 0, on_body, on_done, NULL) != 0,
	      "a second request while one runs is not started");
	got_len = 0;
	done_calls = body_calls = 0;
	cancel_after_body = 1;
	t0 = rt_now_ms();
	while (!body_calls && rt_now_ms() - t0 < 30000) {
		fuji_http_poll(&h);
		card_turn();
	}
	cancel_after_body = 0;
	turns_ms(1000);
	check(body_calls == 1 && done_calls == 0 && !fuji_http_busy(&h),
	      "cancelled from on_body: no more on_body, no on_done, not busy");
	fuji_http_cancel(&h);                       /* idle: nothing happens */
	r = fetch("GET", "https://peer.lisa.test:8443/hello", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "after a cancel the next request runs");
	check(fuji_http_start(&h, "GET", "ftp://peer.lisa.test/x", NULL, 0, on_body, on_done, NULL) != 0 &&
	      !fuji_http_busy(&h), "an ftp:// URL is not started");

	/* no local or private address unless the test allows it */
	fuji_http_allow_local(0);
	r = fetch("GET", "https://peer.lisa.test:8443/hello?refused-a", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a name that resolves to a private address: NOCONN");
	r = fetch("GET", "https://198.18.85.1:8443/hello?refused-b", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a private literal: NOCONN");
	r = fetch("GET", "http://six.lisa.test:8080/hello?refused-c", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a name with only a unique-local IPv6 address: NOCONN");
	r = fetch("GET", "https://pub.lisa.test:8443/hello", NULL, 0);
	check(r == FUJI_ST_OK && body_is("hello\n", 6), "a name with a public address: OK");
	r = fetch("GET", "https://pub.lisa.test:8443/redirect", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a redirect to a name with a private address: NOCONN");
	r = fetch("GET", "https://pub.lisa.test:8443/redirect-ten", NULL, 0);
	check(r == FUJI_ST_NOCONN && got_len == 0, "a redirect to a private literal: NOCONN");
}

int main(int argc, char **argv)
{
	u8 ifr[40];
	if (argc < 2) {
		fprintf(stderr, "usage: t_fuji_http TAPNAME [-v]\n");
		return 2;
	}
	verbose = argc > 2 && !strcmp(argv[2], "-v");
	if (verbose)
		rt_log_level = RT_LOG_INFO;
	tap = open("/dev/net/tun", O_RDWR | O_NONBLOCK);
	memset(ifr, 0, sizeof ifr);
	strncpy((char *)ifr, argv[1], 15);
	*(short *)(ifr + 16) = IFF_TAP | IFF_NO_PI;
	if (tap < 0 || ioctl(tap, TUNSETIFF, ifr) < 0) {
		perror("t_fuji_http: the TAP interface");
		return 1;
	}
	block.b.magic = rt_htonl(LISACARD_MAGIC);
	block.b.version = rt_htons(LISACARD_VERSION);
	block.b.cols = rt_htons(80);
	block.b.rows = rt_htons(24);
	block.b.host_flags = rt_htons(LISACARD_H_NET | LISACARD_H_LINK);
	memcpy(block.b.hwaddr, mac, 6);
	card_main(&block.b);
	if (!checks)
		failures++;
	printf("t_fuji_http: %d checks, %d failed\n", checks, failures);
	return failures ? 1 : 0;
}
