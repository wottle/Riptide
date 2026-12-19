/*
 * Riptide - the Lisa's network card: the FujiNet on Serial B (see fuji_card.h).
 *
 * M: operations are the host's, one outstanding at a time (media_seq / media_ack). The responder's
 * media callbacks are synchronous (media_data "taken", media_end the insert's outcome), so each sends
 * its op and takes card turns until the host acknowledges it (or 10 s pass: the mount then fails).
 * What the Lisa sends in those turns is queued and fed to the responder afterwards.
 *
 * media_end(ctx, 0) (a cancel) cancels the HTTP request and, if the host was told BEGIN, sends END with
 * failure (media_total 0). If no BEGIN went out (the header was refused, the request failed first) no op
 * is sent; after END(1) was answered the responder never cancels, so the host never sees a second END.
 *
 * If the host never acknowledges an op (10 s), the op fails and the mount with it; the card sends nothing new
 * until the host acknowledges that op. The host must then treat a new BEGIN while one is open as "discard the
 * old image". The host must keep the card's M: fields (media_seq, media_op, media_len, media_total, media[]) as
 * the card left them between turns: the card reads media_seq back. It sets to_lisa_len and to_card_taken to 0
 * before every turn (lisacard.h), and each turn here writes both.
 *
 * Waiting inside a media op, each turn also answers LisaTCP's pending exchange and runs its poll, as ltcp_main does
 * (the kernel gives an exchange only a few turns); neither touches the responder or the HTTP client. If the host
 * switches the FujiNet off (or the block goes) during a wait, the session is dead: nothing more is written to the
 * serial block, the request is cancelled and the responder dropped before fuji_card_turn returns.
 *
 * N: answers stream (16 December 2026): each turn the HTTP client is given no more of the body than the
 * responder's window has room for (fujibus_http_room), so a long answer waits with the server while the
 * Lisa reads; the responder cancels the request (h_cancel) when the Lisa closes, opens again or mounts.
 *
 * A GET cut short is resumed inside fuji_http (16 December 2026): the responder sees only a pause in the body, and
 * its window goes on serving the Lisa meanwhile. The responder's line per packet is off unless asked for.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include <string.h>
#include "card.h"
#include "fuji_card.h"
#include "fujibus.h"
#include "fuji_http.h"

#define MEDIA_WAIT_US 10000000ull
#define STASH_MAX 4096u

static fujibus_t fb;
static struct fuji_http http;
static int active;
static uint32_t host_time;
static void host_dns_apply(const struct lisacard_serial *s);
static uint32_t dns_given;                      /* the name server the host asked us to put first (lisa.dns=), as given */

static uint8_t stash[STASH_MAX];       /* the Lisa's bytes not yet given to the responder */
static unsigned stash_head, stash_len;

static int began;                      /* the host was told BEGIN and not yet END */
static int disk_in;                    /* the last STATUS answer */
static int stuck;                      /* an op was sent and never acknowledged */
static int dead;                       /* the host switched the FujiNet off (or the block went) mid-wait */
static unsigned last_room;             /* the last turn's to_lisa_room: the host's ring has room to spare when full */
static size_t moved;                   /* body bytes the HTTP client gave in this turn's poll */

static struct lisacard_serial *cur(void)
{
	struct lisacard_ltcp *t = card_ltcp();
	if (!t || rt_ntohl(t->serial.magic) != LISACARD_SERIAL_MAGIC || !(rt_ntohs(t->serial.host_flags) & LISACARD_SB_H_ON))
		return NULL;
	return &t->serial;
}

/* take as much of this turn's bytes from the Lisa as the stash holds; to_card_taken tells the host how many (it
   sends the rest again) */
static void take_in(struct lisacard_serial *s)
{
	unsigned n = rt_ntohs(s->to_card_len), i;
	if (n > LISACARD_SB_DATA)
		n = LISACARD_SB_DATA;
	if (n > STASH_MAX - stash_len)
		n = STASH_MAX - stash_len;
	for (i = 0; i < n; i++)
		stash[(stash_head + stash_len++) % STASH_MAX] = s->to_card[i];
	s->to_card_taken = rt_htons((u16)n);
}

/* Between this turn's end and the next: nothing for the Lisa, the host's bytes kept, LisaTCP served.
   0: the host has switched the FujiNet off or the block is gone (the session is dead). */
static int next_turn(void)
{
	struct lisacard_serial *s = cur();
	struct lisacard_ltcp *t;
	if (dead)
		return 0;
	if (s)
		s->to_lisa_len = 0;
	t = card_ltcp();
	if (t && rt_ntohs(t->req_seq) != rt_ntohs(t->ans_seq)) {
		ltcp_answer(t->exch, sizeof t->exch);
		t->ans_seq = t->req_seq;
	}
	ltcp_poll();
	card_hurry = 1;
	card_turn();
	if (card_ending) {
		dead = 1;
		return 0;
	}
	s = cur();
	if (!s) {
		dead = 1;
		return 0;
	}
	take_in(s);
	host_dns_apply(s);
	if (rt_ntohl(s->host_time))
		host_time = rt_ntohl(s->host_time);
	return 1;
}

/* lisa.dns= on the host: its name server goes first, before the lease's (the owner's AdGuard did not answer the card
   on the WiFi for the later lookups, 19 December 2026). The word comes as the host wrote it: network order. */
static void host_dns_apply(const struct lisacard_serial *s)
{
	uint32_t d = s->host_dns;
	if (d == 0 || d == dns_given)
		return;
	rt_lock();
	if (rt_dns_prefer_server(d) == 0)
		dns_given = d;
	rt_unlock();
}

/* one op to the host; its result (an LISACARD_MEDIA_* code, or STATUS's 1/0), or -1 if it never came */
static int media_op(unsigned op, uint32_t total, const void *data, unsigned len, int *result)
{
	struct lisacard_serial *s = cur();
	uint16_t seq;
	uint64_t end;
	if (!s || dead)
		return -1;
	if (stuck) {
		if (rt_ntohs(s->media_ack) != rt_ntohs(s->media_seq))
			return -1;
		stuck = 0;
	}
	if (len > LISACARD_MEDIA_DATA)
		len = LISACARD_MEDIA_DATA;
	if (len)
		memcpy(s->media, data, len);
	s->media_op = rt_htons((u16)op);
	s->media_len = rt_htons((u16)len);
	s->media_total = rt_htonl(total);
	seq = (uint16_t)(rt_ntohs(s->media_seq) + 1);
	if (!seq)
		seq = 1;
	s->media_seq = rt_htons(seq);
	end = port_micros() + MEDIA_WAIT_US;
	for (;;) {
		if (!next_turn())
			return -1;
		s = cur();
		if (rt_ntohs(s->media_ack) == seq) {
			*result = (int16_t)rt_ntohs((u16)s->media_result);
			return 0;
		}
		if (port_micros() > end) {
			stuck = 1;
			return -1;
		}
	}
}

/* ---- the responder's host ---- */
static void on_body(void *ctx, const uint8_t *p, size_t n)
{
	moved += n;
	fujibus_http_body(&fb, p, n);
}
static void on_done(void *ctx, int status)
{
	fujibus_http_done(&fb, status, NULL, 0);
}
static int h_http_start(void *ctx, const char *method, const char *url, const uint8_t *body, size_t len)
{
	fuji_http_cancel(&http);                    /* one request at a time */
	return fuji_http_start(&http, method, url, body, len, on_body, on_done, NULL) == 0 ? 0 : -1;
}
static void h_cancel(void *ctx)
{
	fuji_http_cancel(&http);                    /* synchronous: nothing more arrives for it */
}
static void h_log(void *ctx, const char *msg)
{
	port_log(msg);
}
static int h_disk_present(void *ctx)
{
	int r;
	if (media_op(LISACARD_MEDIA_STATUS, 0, NULL, 0, &r) == 0)
		disk_in = r != 0;
	return disk_in;
}
static int h_begin(void *ctx, const char *name, uint32_t total)
{
	int r;
	size_t n = strlen(name) + 1;
	if (n > LISACARD_MEDIA_DATA)
		n = LISACARD_MEDIA_DATA;
	if (media_op(LISACARD_MEDIA_BEGIN, total, name, (unsigned)n, &r) != 0 || r != LISACARD_MEDIA_OK)
		return 1;
	began = 1;
	return 0;
}
static int h_data(void *ctx, const uint8_t *p, size_t n)
{
	while (n) {
		int r;
		size_t k = n > LISACARD_MEDIA_DATA ? LISACARD_MEDIA_DATA : n;
		if (media_op(LISACARD_MEDIA_DATA_OP, 0, p, (unsigned)k, &r) != 0 || r != LISACARD_MEDIA_OK)
			return 1;
		p += k;
		n -= k;
	}
	return 0;
}
static int h_end(void *ctx, int ok)
{
	int r = 0;
	if (!ok) {
		fuji_http_cancel(&http);                /* synchronous: nothing more arrives for it */
		if (began) {
			began = 0;
			media_op(LISACARD_MEDIA_END, 0, NULL, 0, &r);
		}
		return 0;
	}
	began = 0;
	if (media_op(LISACARD_MEDIA_END, 1, NULL, 0, &r) != 0)
		return FUJI_MERR_INSERT;
	switch (r) {
	case LISACARD_MEDIA_OK:       return 0;
	case LISACARD_MEDIA_E_SIZE:   return FUJI_MERR_TOO_BIG;
	case LISACARD_MEDIA_E_FORMAT: return FUJI_MERR_NOT_DC42;
	default:                      return FUJI_MERR_INSERT;
	}
}
static int h_eject(void *ctx)
{
	int r;
	if (media_op(LISACARD_MEDIA_EJECT, 0, NULL, 0, &r) != 0)
		return FUJI_EJECT_FAILED;
	switch (r) {
	case LISACARD_MEDIA_OK:       return FUJI_EJECT_OK;
	case LISACARD_MEDIA_E_NODISK: return FUJI_EJECT_NO_DISK;
	case LISACARD_MEDIA_E_BUSY:   return FUJI_EJECT_BUSY;
	default:                      return FUJI_EJECT_FAILED;
	}
}
static uint32_t h_now(void *ctx)
{
	return host_time;
}
static const fujibus_host_t host = {
	h_http_start, h_log, h_disk_present, h_begin, h_data, h_end, h_eject, h_now, h_cancel
};

static void drop(void)
{
	if (!active)
		return;
	fuji_http_cancel(&http);
	fujibus_free(&fb);
	active = 0;
	dead = 0;
	stash_head = stash_len = 0;
	last_room = 0;
	moved = 0;
	began = 0;
	stuck = 0;
}

void fuji_card_turn(struct lisacard_serial *s)
{
	unsigned room, n;
	if (dead)                                   /* the host switched it off during a wait: dropped before anything else */
		drop();
	if (rt_ntohl(s->magic) != LISACARD_SERIAL_MAGIC || !(rt_ntohs(s->host_flags) & LISACARD_SB_H_ON)) {
		drop();
		return;
	}
	if (!active) {
		fujibus_init(&fb, &host, NULL);
		/* a line per packet only when asked for (16 December 2026): the card's -v (riptide-lisacard -v, lisarun's
		   card log at INFO) or a build with FUJI_VERBOSE=1 (make -f Makefile.lisa ... FUJI_VERBOSE=1) */
#ifdef FUJI_VERBOSE
		fb.verbose = 1;
#else
		fb.verbose = rt_log_level >= RT_LOG_INFO;
#endif
#ifdef FUJI_ALLOW_LOCAL                         /* the test build only: the production card never reaches a private address */
		fb.allow_local = 1;
		fuji_http_allow_local(1);
#endif
		active = 1;
	}
	if (rt_ntohl(s->host_time)) {
		host_time = rt_ntohl(s->host_time);
		fuji_http_set_time(host_time);
	}
	take_in(s);
	host_dns_apply(s);
	s->to_lisa_len = 0;
	fujibus_poll(&fb, (uint32_t)(port_micros() / 1000u));  /* this turn's time, before a STATUS may be held */
	while (stash_len && !dead) {               /* a media op may take turns and add to the stash */
		uint8_t b = stash[stash_head];
		stash_head = (stash_head + 1) % STASH_MAX;
		stash_len--;
		fujibus_rx_byte(&fb, b);
	}
	if (dead) {                                 /* switched off (or the block gone) in a wait: write nothing more */
		drop();
		return;
	}
	moved = 0;
	fuji_http_poll_max(&http, fujibus_http_room(&fb));   /* no more of an N: answer than its window can take */
	fujibus_poll(&fb, (uint32_t)(port_micros() / 1000u)); /* a STATUS held for bytes is answered after 3 s at most */
	if (host_time)
		fuji_http_set_time(host_time);
	s = cur();
	if (!s || dead) {
		if (dead)
			drop();
		return;
	}
	room = rt_ntohs(s->to_lisa_room);
	if (room > LISACARD_SB_DATA)
		room = LISACARD_SB_DATA;
	last_room = room;
	for (n = 0; n < room; n++) {
		int c = fujibus_tx_pop(&fb);
		if (c < 0)
			break;
		s->to_lisa[n] = (uint8_t)c;
	}
	s->to_lisa_len = rt_htons((u16)n);
}

/* a turn soon helps only if it can make progress: bytes for the Lisa wait for a turn at once only while the host
   gave a whole turn's room (less means its ring is nearly full and drains at 9600 baud; none, that it takes
   nothing: the usual turns are enough); the HTTP request only while its body is coming (the last poll gave
   bytes), not while it waits for a name, a connection or a slow server, nor while the N: window is full (the
   Lisa's READs come as stash bytes) */
int fuji_card_busy(void)
{
	return active && !dead && ((moved && fuji_http_busy(&http)) || stash_len ||
	                           (fb.tx_count && last_room == LISACARD_SB_DATA));
}
