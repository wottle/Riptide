/*
 * Riptide - the Lisa's network card: an HTTP and HTTPS client for the card's FujiNet (fuji_http.h has the
 * backstory and the rules, 15 December 2026).
 *
 * A request is a state machine that fuji_http_poll() moves on without waiting, on the stack's own
 * non-blocking calls, as LisaTCP's provider (ltcp_prov.c) uses them: a lookup (rt_dns_lookup_*), a
 * connection to each address that may be reached in turn (a non-blocking connect), then the request out
 * and the answer in, through BearSSL's engine for https (the approach of Aurora68's browser,
 * mac/browser/engine/http.c, GPL-2.0-only as this is). The answer's head is read whole (up to 4 KiB);
 * its body goes to on_body as it comes, taken out of its chunks when it is chunked, and never more of it in
 * one poll than fuji_http_poll_max allows (16 December 2026): the rest waits in BearSSL's buffer (not
 * acknowledged) or the socket (not received), so that the server waits for the Lisa's reading.
 *
 * Memory: the struct fuji_http is the caller's; while a request runs it has one block of about 8 KiB
 * from the pool (the URLs, the answer's head, a receive buffer), the request's head and a copy of its
 * body and, for https, BearSSL's contexts and its full-duplex record buffer (about 40 KiB); all of it
 * goes back to the pool when the request ends.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "card.h"
#include "fuji_http.h"
#include "fujibus.h"
#include "rt/rt_ip6.h"
#include "bearssl.h"

/* the anchors (fuji_ta.c, made by tools/lisa/mkta.py from a CA bundle) */
extern const br_x509_trust_anchor fuji_tas[];
extern const size_t fuji_tas_n;
extern const uint32_t fuji_build_time;

#define FH_NFDS       8                         /* the request's socket and its lookup's */
#define FH_ADDRS      8
#define FH_REDIRECTS  5
#define FH_LOOK_MS    10000
#define FH_CONN_MS    10000                     /* for each address */
#define FH_CONN6_MS   1500                      /* an IPv6 address's, 19 December 2026: IPv6 was dead for the first seconds on the owner's WiFi (error 65, then 10 s
                                                   of nothing, twice: 20 s before the IPv4 address was tried); a working one answers in 10 to 20 ms */
#define FH_IDLE_MS    30000                     /* nothing sent or received for so long: the request fails */
#define FH_HOLD_MS    180000                    /* the body held back for room so long (nobody reads): it fails */
#define FH_HEAD_MAX   4096
#define FH_RX         2048
#define FH_RESUMES    3                         /* a GET cut short is resumed so many times at most (16 December 2026) */
#define FH_STALL_MS   8000                      /* a resumable body with nothing received for so long: resumed (fix round 1) */
#define FH_RECONN_MS  3000                      /* a resume's connection, for each address (fix round 1) */
static const u16 backoff_ms[FH_RESUMES] = { 100, 1000, 2000 };   /* before each resume */
#define FH_RCVBUF     65536                     /* the socket's receive buffer: the reader is a Lisa behind a 32 KiB window,
                                                   and auto-tuning to net.inet.tcp.rmem_max (256 KB) would put the card's
                                                   1 MiB pool under memory pressure on every pause (16 December 2026) */
#define FH_VALID      128                       /* the longest ETag or Last-Modified kept to check a resume against */

enum { FH_IDLE, FH_FAIL, FH_NET, FH_RESOLVE, FH_CONNECT, FH_IO, FH_WAIT };
enum { BODY_LENGTH, BODY_CHUNKED, BODY_CLOSE };
enum { CH_SIZE, CH_EXT, CH_DATA, CH_DATA_END, CH_TRAILER };

struct fh_tls {
	br_ssl_client_context sc;
	br_x509_minimal_context xc;
	u8 buf[BR_SSL_BUFSIZE_BIDI];
};

struct fuji_http_x {
	char method[8];
	char url[FUJI_HTTP_URL_MAX];
	char auth[260];                             /* the URL's host[:port], for the Host header and the local rule */
	char host[256];                             /* the name or the literal (without brackets) */
	const char *path;                           /* in url: from its '/' (or "/") */
	u16 port;
	u8 https, redirects, naddr, at;
	u8 *body;                                   /* the request's body (a copy) */
	u32 body_len;
	u8 *req;                                    /* the request's head as it goes out (the body follows it) */
	u32 req_head, req_len, req_sent;            /* the head's bytes, the head's and body's, and how many went */
	struct rt_dns_lookup *look;
	rt_in6_addr addr[FH_ADDRS];                 /* the IPv4 ones mapped */
	int fd;
	u32 mark;                                   /* rt_now_ms() at the phase's start or the last progress */
	u32 t0;                                     /* rt_now_ms() when this request first looked its name up (the timing lines in the log) */
	struct fh_tls *tls;
	/* the answer */
	u8 in_body, mode, ch_state, ch_digits;
	int code;
	u32 left;                                   /* BODY_LENGTH: bytes to come; chunked: of this chunk */
	u32 line;                                   /* a chunked body's trailer: this line's length */
	u32 head_len;
	size_t budget;                              /* body bytes on_body may still be given in this poll */
	u8 held;                                    /* this poll stopped at the budget: the body waits for room */
	u32 free_mark;                              /* rt_now_ms() at the last body delivery or poll not held back */
	u32 rx_at, rx_n;                            /* plain http: bytes received and not yet fed (rx[rx_at..]) */
	u32 delivered;                              /* body bytes given to on_body (for the failure's log line) */
	int neterr;                                 /* the last send's or receive's error (a positive RT_E*) */
	const char *why;                            /* fail_later's reason */
	/* resuming (16 December 2026): a GET answered 200 with a Content-Length may be resumed with a Range */
	u8 resumable;                               /* the first answer was such a one: total and the validators hold */
	u8 resuming;                                /* a resume is under way: its answer must be the rest (206) */
	u8 resumes;                                 /* how many were started */
	u32 total;                                  /* the body's whole length (the first answer's Content-Length) */
	u32 wait_ms;                                /* FH_WAIT: the pause before the next resume */
	char etag[FH_VALID];                        /* the first answer's ETag (empty: none) */
	char lastmod[FH_VALID];                     /* and its Last-Modified */
	char location[FUJI_HTTP_URL_MAX];
	u8 head[FH_HEAD_MAX];
	u8 rx[FH_RX];
};

static struct rt_sockctx ctx;
static int ctx_ok, allow_local;
static u32 hold_limit = FH_HOLD_MS;
static u32 host_time, host_time_at;

void fuji_http_allow_local(int on) { allow_local = on != 0; }
void fuji_http_set_hold_limit(uint32_t ms) { hold_limit = ms ? ms : FH_HOLD_MS; }
void fuji_http_set_time(uint32_t unix_seconds)
{
	host_time = unix_seconds;
	host_time_at = rt_now_ms();
}

/* Riptide's clock when it is set (NTP), else the host's, and never before the anchors were made */
static u32 now_unix(void)
{
	u32 t = rt_wallclock();
	if (!t && host_time)
		t = host_time + (rt_now_ms() - host_time_at) / 1000u;
	return t < fuji_build_time ? fuji_build_time : t;
}

/* ---- the end of a request ---- */
static void release(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	h->state = FH_IDLE;
	h->x = NULL;
	h->gen++;
	if (!x)
		return;
	if (x->look)
		rt_dns_lookup_free(x->look);
	if (x->fd >= 0)
		rt_api_close(&ctx, x->fd);
	rt_free(x->tls);
	rt_free(x->req);
	rt_free(x->body);
	rt_free(x);
}

/* everything is let go before on_done, which may start the next request */
static void finish(struct fuji_http *h, int status)
{
	void (*done)(void *, int) = h->on_done;
	void *c = h->ctx;
	release(h);
	if (done)
		done(c, status);
}

static int so_error(int fd);

/* The request fails (NOCONN), and says why in the card's log at WARN, which the Pi's kernel log keeps (16 December
   2026: on the owner's Pi 3 a 267,776-byte bundle stopped at 65% for Lisa Store, and nothing said why; on a PC it
   never failed): the reason, how much of the body came, and the connection's state then. */
static void fail(struct fuji_http *h, const char *why)
{
	struct fuji_http_x *x = h->x;
	struct rt_tcp_info ti;
	u32 len = sizeof ti;
	char left[24];
	int err = 0;
	memset(&ti, 0, sizeof ti);
	left[0] = 0;
	if (x->fd >= 0) {
		rt_api_getsockopt(&ctx, x->fd, RT_IPPROTO_TCP, RT_TCP_INFO, &ti, &len);
		err = so_error(x->fd);
	}
	if (x->resumable)
		rt_snprintf(left, sizeof left, ", %lu to come", (unsigned long)(x->total - x->delivered));
	else if (x->in_body && x->mode == BODY_LENGTH)
		rt_snprintf(left, sizeof left, ", %lu to come", (unsigned long)x->left);
	rt_log(RT_LOG_WARN, "fuji_http: failed: %s; %lu body bytes delivered%s", why, (unsigned long)x->delivered, left);
	rt_log(RT_LOG_WARN, "fuji_http: tcp state %u error %d (last %d), %lu bytes in, window %lu, %lu zero windows "
	       "%lu ms, %lu RTOs; pool %lu free", ti.tcpi_state, err, x->neterr, (unsigned long)ti.tcpi_bytes_received,
	       (unsigned long)ti.tcpi_rcv_wnd, (unsigned long)ti.tcpi_zwin_out, (unsigned long)ti.tcpi_zwin_ms,
	       (unsigned long)ti.tcpi_rto_timeouts, (unsigned long)rt_os_mem_avail(NULL));
	finish(h, FUJI_ST_NOCONN);
}

static void close_conn(struct fuji_http_x *x);

/* A connection that ended before the body's end (an RST, a close without close_notify or before the Content-Length's
   end, a TLS error mid-body, nothing received for 8 s with room, nothing at all for 30 s), or a resume's lookup or
   connection that could not be made (it uses up a try): if the request is a GET
   whose first answer was 200 with a Content-Length, it is resumed (16 December 2026; on the owner's Pi 3 over WiFi
   a 267,776-byte bundle stopped once at 65%): after a pause (backoff_ms: 0.1, 1, 2 s) a new connection to
   the same (final) URL asks for the rest, Range: bytes=<delivered>-, If-Range: the first answer's validator, and
   only a 206 whose Content-Range is exactly that rest of the same length, with the same ETag (or Last-Modified),
   is taken (parse_head). on_body sees one body; the responder's window keeps serving the Lisa meanwhile. At most
   FH_RESUMES times; anything else fails as before (NOCONN). One line at WARN says why, and which try it is. */
static void fail_or_resume(struct fuji_http *h, const char *why)
{
	struct fuji_http_x *x = h->x;
	struct rt_tcp_info ti;
	u32 len = sizeof ti;
	int err = 0;
	if (!x->resumable || (!x->in_body && !x->resuming) || x->resumes >= FH_RESUMES || strcmp(x->method, "GET")) {
		fail(h, why);
		return;
	}
	memset(&ti, 0, sizeof ti);
	if (x->fd >= 0) {
		rt_api_getsockopt(&ctx, x->fd, RT_IPPROTO_TCP, RT_TCP_INFO, &ti, &len);
		err = so_error(x->fd);
	}
	x->resumes++;
	rt_log(RT_LOG_WARN, "fuji_http: resuming (try %u of %u) after: %s; %lu body bytes delivered, %lu to come; "
	       "tcp state %u error %d (last %d)", x->resumes, FH_RESUMES, why, (unsigned long)x->delivered,
	       (unsigned long)(x->total - x->delivered), ti.tcpi_state, err, x->neterr);
	close_conn(x);
	if (x->look) {
		rt_dns_lookup_free(x->look);
		x->look = NULL;
	}
	x->in_body = 0;
	x->head_len = 0;
	x->rx_at = x->rx_n = 0;
	x->neterr = 0;
	x->resuming = 1;
	x->wait_ms = backoff_ms[x->resumes - 1];
	x->mark = rt_now_ms();
	h->state = FH_WAIT;
}

/* a send or receive that failed: its error said (RT_ECONNRESET, 54, is the server's or a middlebox's reset) */
static void fail_net(struct fuji_http *h, const char *what)
{
	char why[40];
	rt_snprintf(why, sizeof why, "%s failed (error %d)", what, h->x->neterr);
	fail_or_resume(h, why);
}

static void fail_later(struct fuji_http *h, const char *why)
{
	h->x->why = why;
	h->state = FH_FAIL;
}

void fuji_http_cancel(struct fuji_http *h)
{
	if (h && h->state != FH_IDLE)
		release(h);
}

int fuji_http_busy(const struct fuji_http *h) { return h && h->state != FH_IDLE; }

/* ---- URLs ---- */
static int is_digit(int c) { return c >= '0' && c <= '9'; }
static int is_alnum(int c) { return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/* x->url into its parts: 0, or -1 for a URL this client does not take */
static int parse_url(struct fuji_http_x *x)
{
	char *p = x->url, *a, *q;
	const char *e;
	u32 n, port = 0;
	if (!rt_strncasecmp(p, "https://", 8)) {
		x->https = 1;
		p += 8;
	} else if (!rt_strncasecmp(p, "http://", 7)) {
		x->https = 0;
		p += 7;
	} else
		return -1;
	for (q = p; *q; q++)
		if ((u8)*q <= 0x20 || (u8)*q >= 0x7f)  /* nothing that could end the request's line or a header */
			return -1;
	q = strchr(p, '#');                         /* a fragment is not sent */
	if (q)
		*q = 0;
	a = p;
	while (*p && *p != '/' && *p != '?')
		p++;
	n = (u32)(p - a);
	if (n == 0 || n >= sizeof x->auth || *p == '?')     /* "http://host?q" is refused rather than rewritten */
		return -1;
	memcpy(x->auth, a, n);
	x->auth[n] = 0;
	x->path = *p ? p : "/";
	if (x->auth[0] == '[') {                    /* an IPv6 literal */
		e = strchr(x->auth, ']');
		if (!e || e == x->auth + 1 || (u32)(e - x->auth - 1) >= sizeof x->host)
			return -1;
		memcpy(x->host, x->auth + 1, (u32)(e - x->auth - 1));
		x->host[e - x->auth - 1] = 0;
		e++;
	} else {
		for (e = x->auth; *e && *e != ':'; e++)
			if (!is_alnum(*e) && *e != '.' && *e != '-' && *e != '_')
				return -1;                      /* userinfo ('@') among them: refused */
		memcpy(x->host, x->auth, (u32)(e - x->auth));
		x->host[e - x->auth] = 0;
	}
	if (*e == ':') {
		for (e++; is_digit(*e); e++) {
			port = port * 10 + (u32)(*e - '0');
			if (port > 65535)
				return -1;
		}
		if (*e || !port)
			return -1;
	} else if (*e)
		return -1;
	x->port = (u16)(port ? port : x->https ? 443 : 80);
	return x->host[0] ? 0 : -1;
}

/* ---- the connection ---- */
static int ready(int fd, int wr)
{
	u32 set[(FH_NFDS + 31) / 32];
	if (fd < 0 || fd >= FH_NFDS)
		return 0;
	memset(set, 0, sizeof set);
	set[fd >> 5] = 1u << (fd & 31);
	return rt_api_select(&ctx, fd + 1, wr ? NULL : set, wr ? set : NULL, NULL, 0, NULL) > 0;
}

static int so_error(int fd)
{
	s32 e = 0;
	u32 len = sizeof e;
	if (fd < 0 || rt_api_getsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_ERROR, &e, &len) < 0)
		return 0;
	return e;
}

static int local_refused(const u8 *a, u32 len)
{
	if (allow_local || !fujibus_addr_is_local(a, len))
		return 0;
	rt_log(RT_LOG_INFO, "fuji_http: a local or private address refused");
	return 1;
}

static void add_v4(struct fuji_http_x *x, u32 net)
{
	rt_in6_addr *a;
	if (x->naddr >= FH_ADDRS || local_refused((const u8 *)&net, 4))
		return;
	a = &x->addr[x->naddr++];
	memset(a, 0, sizeof *a);
	a->b[10] = a->b[11] = 0xff;
	memcpy(a->b + 12, &net, 4);
}

static void add_v6(struct fuji_http_x *x, const rt_in6_addr *in)
{
	if (x->naddr >= FH_ADDRS || local_refused(in->b, 16))
		return;
	x->addr[x->naddr++] = *in;
}

static void close_conn(struct fuji_http_x *x)
{
	if (x->fd >= 0)
		rt_api_close(&ctx, x->fd);
	x->fd = -1;
	rt_free(x->tls);
	x->tls = NULL;
}

/* a connection to the next address that may be reached; none left: the request fails */
/* how long the connection being tried may take: an IPv6 address gets FH_CONN6_MS, an IPv4 one (and a resume's) the longer limits */
static u32 conn_limit(const struct fuji_http_x *x)
{
	u32 lim = x->resuming ? FH_RECONN_MS : FH_CONN_MS;
	if (x->at > 0 && x->at <= x->naddr && !rt_in6_is_v4mapped(&x->addr[x->at - 1]) && FH_CONN6_MS < lim)
		lim = FH_CONN6_MS;
	return lim;
}

static void connect_next(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	while (x->at < x->naddr) {
		struct rt_sockaddr_in6 sa;
		int one = 1, r;
		s32 v6only = 0, rcvbuf = FH_RCVBUF;
		x->fd = rt_api_socket(&ctx, RT_AF_INET6, RT_SOCK_STREAM, 0);
		if (x->fd < 0)
			break;
		rt_api_ioctl(&ctx, x->fd, RT_FIONBIO, &one);
		rt_api_setsockopt(&ctx, x->fd, RT_IPPROTO_IPV6, RT_IPV6_V6ONLY, &v6only, sizeof v6only);
		rt_api_setsockopt(&ctx, x->fd, RT_SOL_SOCKET, RT_SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
		memset(&sa, 0, sizeof sa);
		sa.sin6_len = RT_SIN6_LEN;
		sa.sin6_family = RT_AF_INET6;
		sa.sin6_port = rt_htons(x->port);
		sa.sin6_addr = x->addr[x->at++];
		if (sa.sin6_addr.b[0] == 0xfe && (sa.sin6_addr.b[1] & 0xc0) == 0x80 && card_nif())
			sa.sin6_scope_id = card_nif()->index;   /* link-local: only when local addresses are allowed */
		r = rt_api_connect(&ctx, x->fd, &sa, sizeof sa);
		if (r == 0 || r == -RT_EINPROGRESS || r == -RT_EALREADY || r == -RT_EISCONN) {
			h->state = FH_CONNECT;
			x->mark = rt_now_ms();
			return;
		}
		close_conn(x);
	}
	fail_later(h, x->naddr ? "no address could be reached" : "no address for the name");
}

/* a name server is known (from DHCP, or configured) */
static int have_servers(void)
{
	int n;
	rt_lock();
	n = rt_dns_get_servers6(NULL, NULL, NULL, 0);
	rt_unlock();
	return n > 0;
}

/* the lookup, or the literal's own address. A name asked for before the network has a name server (the card
   starts with the Lisa's first byte on Serial B, and a program asks at once, before DHCP has answered) waits for
   one, FH_LOOK_MS at most, in FH_NET */
static void resolve(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	rt_in6_addr a6;
	u32 a4;
	int err = 0;
	x->naddr = x->at = 0;
	if (x->t0 == 0) {
		x->t0 = rt_now_ms();
		if (x->t0 == 0)
			x->t0 = 1;
	}
	if (rt_parse_ipv4(x->host, &a4) == 0) {
		add_v4(x, a4);
		connect_next(h);
		return;
	}
	if (rt_inet6_pton(x->host, &a6) == 0) {
		add_v6(x, &a6);
		connect_next(h);
		return;
	}
	if (h->state != FH_NET && !have_servers()) {
		h->state = FH_NET;
		x->mark = rt_now_ms();
		return;
	}
	x->look = rt_dns_lookup_start(&ctx, x->host, RT_AF_UNSPEC, 0, FH_LOOK_MS, &err);
	if (!x->look) {
		fail_later(h, "the name lookup could not start");
		return;
	}
	h->state = FH_RESOLVE;
}

/* the lookup's answer: each address checked, IPv6 first if it reaches beyond the link (RFC 6724 in short) */
static void resolved(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	u32 a4[FH_ADDRS];
	rt_in6_addr a6[FH_ADDRS];
	int n4 = FH_ADDRS, n6 = FH_ADDRS, v6first, r = rt_dns_lookup_poll(x->look);
	if (r == 0)
		return;
	if (r > 0)
		rt_dns_lookup_get(x->look, a4, &n4, a6, &n6, NULL, 0);
	else
		n4 = n6 = 0;
	rt_dns_lookup_free(x->look);
	x->look = NULL;
	rt_lock();
	v6first = rt_he_v6_usable();
	rt_unlock();
	/* IPv6 first when it reaches beyond the link, but interleaved with IPv4 (v6, v4, v6, v4): one dead address of a family
	   must not keep the other family's waiting behind it */
	{
		int i6 = 0, i4 = 0;
		while (i6 < n6 || i4 < n4) {
			if (v6first) {
				if (i6 < n6)
					add_v6(x, &a6[i6++]);
				if (i4 < n4)
					add_v4(x, a4[i4++]);
			} else {
				if (i4 < n4)
					add_v4(x, a4[i4++]);
				if (i6 < n6)
					add_v6(x, &a6[i6++]);
			}
		}
	}
	connect_next(h);
}

/* ---- the request ---- */
static int build_request(struct fuji_http_x *x)
{
	char head[FUJI_HTTP_URL_MAX + 400 + 2 * FH_VALID];
	int with_body = x->body_len || !strcmp(x->method, "POST") || !strcmp(x->method, "PUT");
	int n = rt_snprintf(head, sizeof head, "%s %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: Riptide-FujiNet (Apple Lisa)\r\n"
	                    "Accept: */*\r\nConnection: close\r\n", x->method, x->path, x->auth);
	if (with_body && n > 0 && (u32)n < sizeof head)
		n += rt_snprintf(head + n, sizeof head - (u32)n, "Content-Length: %lu\r\n", (unsigned long)x->body_len);
	if (x->resuming && n > 0 && (u32)n < sizeof head) {     /* the rest, if it is still the same body */
		/* If-Range takes a strong ETag only (RFC 9110, 13.1.5): a weak one is still compared in parse_head */
		const char *v = x->etag[0] && rt_strncasecmp(x->etag, "W/", 2) ? x->etag : x->lastmod;
		n += rt_snprintf(head + n, sizeof head - (u32)n, "Range: bytes=%lu-\r\n", (unsigned long)x->delivered);
		if (v[0] && n > 0 && (u32)n < sizeof head)
			n += rt_snprintf(head + n, sizeof head - (u32)n, "If-Range: %s\r\n", v);
	}
	if (n <= 0 || (u32)n + 2 >= sizeof head)
		return -1;
	memcpy(head + n, "\r\n", 2);
	n += 2;
	rt_free(x->req);
	x->req = rt_malloc((u32)n);
	if (!x->req)
		return -1;
	memcpy(x->req, head, (u32)n);
	x->req_head = (u32)n;
	x->req_len = (u32)n + x->body_len;
	x->req_sent = 0;
	return 0;
}

/* where the request goes on from, and how many bytes are there in one piece */
static const u8 *req_next(const struct fuji_http_x *x, u32 *n)
{
	if (x->req_sent < x->req_head) {
		*n = x->req_head - x->req_sent;
		return x->req + x->req_sent;
	}
	*n = x->req_len - x->req_sent;
	return x->body + (x->req_sent - x->req_head);
}

static int tls_start(struct fuji_http_x *x)
{
	struct fh_tls *t = rt_malloc(sizeof *t);
	u32 now = now_unix();
	u8 seed[32];
	if (!t)
		return -1;
	memset(t, 0, offsetof(struct fh_tls, buf));
	x->tls = t;
	br_ssl_client_init_full(&t->sc, &t->xc, fuji_tas, fuji_tas_n);
	br_ssl_engine_set_versions(&t->sc.eng, BR_TLS12, BR_TLS12);    /* TLS 1.2 only: nothing older */
	/* X.509's days count from 1 January of the year 0 (719,528 of them to 1970) */
	br_x509_minimal_set_time(&t->xc, now / 86400u + 719528u, now % 86400u);
	br_ssl_engine_set_buffer(&t->sc.eng, t->buf, sizeof t->buf, 1);
	rt_random_bytes(seed, sizeof seed);         /* the card seeded Riptide's generator (port_entropy) */
	br_ssl_engine_inject_entropy(&t->sc.eng, seed, sizeof seed);
	memset(seed, 0, sizeof seed);
	return br_ssl_client_reset(&t->sc, x->host, 0) ? 0 : -1;
}

/* the connection is up: the request goes, over TLS or not */
static void connected(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	x->in_body = 0;
	x->head_len = 0;
	x->rx_at = x->rx_n = 0;                     /* nothing left over from an earlier connection (a redirect) */
	x->free_mark = rt_now_ms();
	if (build_request(x) < 0 || (x->https && tls_start(x) < 0)) {
		fail_later(h, "no memory for the request or TLS");
		return;
	}
	h->state = FH_IO;
	x->mark = rt_now_ms();
}

/* ---- the answer ---- */
static void start_redirect(struct fuji_http *h);

/* "D-E/T" (after "bytes "): 0 if read whole */
static int parse_range(const char *s, u32 *d, u32 *e, u32 *t)
{
	u32 *f[3] = { d, e, t };
	int i;
	for (i = 0; i < 3; i++) {
		u32 v = 0;
		if (!is_digit(*s))
			return -1;
		for (; is_digit(*s); s++) {
			if (v > 0x7fffffffu / 10u)
				return -1;
			v = v * 10 + (u32)(*s - '0');
		}
		*f[i] = v;
		if (i < 2 && *s++ != (i ? '/' : '-'))
			return -1;
	}
	return *s ? -1 : 0;
}

/* A resume's answer (16 December 2026): taken only if it is the rest of the same body, a 206 whose Content-Range is
   bytes <delivered>-<total-1>/<total> with a Content-Length to match, and the first answer's ETag (or, without one,
   its Last-Modified, if the 206 says it). Anything else (a 200 with the whole body again: the Range ignored or the
   If-Range not matched; a redirect; another range or length; another ETag) fails the request (NOCONN): never a
   second copy of what the Lisa has, nor a piece of another file. have_len: -1 chunked. 0 to read on, 1 ended. */
static int resume_head(struct fuji_http *h, int code, int have_len, u32 len, const char *etag, const char *lastmod,
                       const char *range)
{
	struct fuji_http_x *x = h->x;
	u32 d, e, t;
	if (code != 206) {
		char why[48];
		rt_snprintf(why, sizeof why, "a resume was answered HTTP %d, not 206", code);
		fail(h, why);
		return 1;
	}
	if (!range || rt_strncasecmp(range, "bytes ", 6) || parse_range(range + 6, &d, &e, &t) < 0 || d != x->delivered ||
	    t != x->total || e + 1 != t) {
		fail(h, "a resume's Content-Range does not match");
		return 1;
	}
	if (have_len <= 0 || len != t - d) {
		fail(h, "a resume's Content-Length does not match");
		return 1;
	}
	if (x->etag[0] && (!etag || strcmp(etag, x->etag))) {
		fail(h, "a resume's ETag is not the first answer's");
		return 1;
	}
	if (!x->etag[0] && x->lastmod[0] && lastmod && strcmp(lastmod, x->lastmod)) {
		fail(h, "a resume's Last-Modified is not the first answer's");
		return 1;
	}
	x->resuming = 0;
	x->in_body = 1;
	x->mode = BODY_LENGTH;
	x->left = len;
	return 0;
}

/* the head, whole: 0 to read on, 1 when the request has been dealt with (it ended, or went elsewhere) */
static int parse_head(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	char *p = (char *)x->head, *end = p + x->head_len, *line, *nl;
	const char *etag = NULL, *lastmod = NULL, *range = NULL;
	int chunked = 0, have_len = 0;
	u32 len = 0;
	x->location[0] = 0;
	end[-1] = 0;                                /* the head's last '\n': a string from here */
	nl = strchr(p, '\n');
	if (rt_strncasecmp(p, "HTTP/1.", 7) || !nl || nl - p < 12 || p[8] != ' ' || !is_digit(p[9]) ||
	    !is_digit(p[10]) || !is_digit(p[11])) {
		fail(h, "not an HTTP answer");
		return 1;
	}
	x->code = (p[9] - '0') * 100 + (p[10] - '0') * 10 + (p[11] - '0');
	for (line = nl + 1; line < end && *line; line = nl + 1) {
		char *v, *e;
		nl = strchr(line, '\n');
		if (!nl)
			nl = end - 1;
		*nl = 0;
		if (nl > line && nl[-1] == '\r')
			nl[-1] = 0;
		v = strchr(line, ':');
		if (!v)
			continue;
		*v++ = 0;
		while (*v == ' ' || *v == '\t')
			v++;
		for (e = v + strlen(v); e > v && (e[-1] == ' ' || e[-1] == '\t'); )
			*--e = 0;
		if (!rt_strcasecmp(line, "Content-Length")) {
			const char *d = v;
			if (have_len)                       /* two of them: not to be trusted */
				have_len = -1;
			else
				have_len = *d ? 1 : -1;
			for (len = 0; *d && have_len > 0; d++) {
				if (!is_digit(*d) || len > 0x7fffffffu / 10u)
					have_len = -1;
				else
					len = len * 10 + (u32)(*d - '0');
			}
		} else if (!rt_strcasecmp(line, "Transfer-Encoding")) {
			const char *c;
			for (c = v; *c; c++)
				if (!rt_strncasecmp(c, "chunked", 7))
					chunked = 1;
		} else if (!rt_strcasecmp(line, "Location"))
			rt_strlcpy(x->location, strlen(v) < sizeof x->location ? v : "", sizeof x->location);
		else if (!rt_strcasecmp(line, "ETag"))
			etag = v;
		else if (!rt_strcasecmp(line, "Last-Modified"))
			lastmod = v;
		else if (!rt_strcasecmp(line, "Content-Range"))
			range = v;
	}
	if (x->code >= 100 && x->code < 200) {      /* 100 Continue and its kin: the real head follows */
		x->head_len = 0;
		return 0;
	}
	if (x->resuming)
		return resume_head(h, x->code, chunked ? -1 : have_len, len, etag, lastmod, range);
	if (x->code == 301 || x->code == 302 || x->code == 303 || x->code == 307 || x->code == 308) {
		start_redirect(h);
		return 1;
	}
	if (x->code < 200 || x->code > 299) {       /* no body for the Lisa: only the status */
		char why[16];
		if (x->code == 404 || x->code == 410) {
			finish(h, FUJI_ST_NOTFOUND);
			return 1;
		}
		rt_snprintf(why, sizeof why, "HTTP %d", x->code);
		fail(h, why);
		return 1;
	}
	if (!strcmp(x->method, "HEAD") || x->code == 204 || x->code == 205 || (!chunked && have_len > 0 && !len)) {
		finish(h, FUJI_ST_OK);
		return 1;
	}
	if (have_len < 0 && !chunked) {
		fail(h, "a Content-Length that cannot be read");
		return 1;
	}
	x->in_body = 1;
	x->mode = chunked ? BODY_CHUNKED : have_len ? BODY_LENGTH : BODY_CLOSE;
	x->left = chunked ? 0 : len;
	/* a GET's 200 with a Content-Length may be resumed if it is cut short, its validators kept to check the rest by */
	/* (fix round 1) a weak ETag alone cannot go in If-Range: without a Last-Modified, nothing could stop a resume
	   from taking the rest of a changed file (Cloudflare weakens ETags it compresses); with no validator at all the
	   length is all there is, and the rest is taken on the length alone */
	if (!strcmp(x->method, "GET") && x->code == 200 && x->mode == BODY_LENGTH && (!etag || strlen(etag) < FH_VALID) &&
	    (!lastmod || strlen(lastmod) < FH_VALID) && !(etag && !rt_strncasecmp(etag, "W/", 2) && !lastmod)) {
		x->resumable = 1;
		x->total = len;
		rt_strlcpy(x->etag, etag ? etag : "", sizeof x->etag);
		rt_strlcpy(x->lastmod, lastmod ? lastmod : "", sizeof x->lastmod);
	}
	x->ch_state = CH_SIZE;
	x->ch_digits = 0;
	return 0;
}

/* bytes of the body to on_body: 1 if the request was cancelled there */
static int give(struct fuji_http *h, const u8 *p, u32 n)
{
	u32 g = h->gen;
	if (n) {
		h->x->free_mark = rt_now_ms();          /* the body moves: the reader is reading (the hold limit) */
		h->x->delivered += n;
	}
	if (n && h->on_body)
		h->on_body(h->ctx, p, n);
	return h->gen != g;
}

static int head_ends(const struct fuji_http_x *x)    /* the head so far ends with an empty line */
{
	u32 n = x->head_len;
	return n >= 2 && x->head[n - 1] == '\n' &&
	       (x->head[n - 2] == '\n' || (n >= 3 && x->head[n - 2] == '\r' && x->head[n - 3] == '\n'));
}

/* a chunked body's framing, a byte at a time: 1 if the request is over */
static int chunk_byte(struct fuji_http *h, u8 c)
{
	struct fuji_http_x *x = h->x;
	switch (x->ch_state) {
	case CH_SIZE:
		if (is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			if (x->left > 0x07ffffffu)
				break;                          /* too long: refused below */
			x->left = x->left * 16 + (u32)(is_digit(c) ? c - '0' : (c | 0x20) - 'a' + 10);
			x->ch_digits = 1;
			return 0;
		}
		if (!x->ch_digits)
			break;
		x->ch_state = CH_EXT;
		/* fall through */
	case CH_EXT:                                /* an extension, or the CR: up to the line's end */
		if (c == '\n') {
			x->ch_digits = 0;
			x->line = 0;
			x->ch_state = x->left ? CH_DATA : CH_TRAILER;
		}
		return 0;
	case CH_DATA_END:
		if (c == '\r')
			return 0;
		if (c != '\n')
			break;
		x->ch_state = CH_SIZE;
		x->left = 0;
		return 0;
	case CH_TRAILER:                            /* header lines, until an empty one */
		if (c == '\r')
			return 0;
		if (c != '\n') {
			x->line++;
			return 0;
		}
		if (x->line) {
			x->line = 0;
			return 0;
		}
		finish(h, FUJI_ST_OK);
		return 1;
	}
	fail(h, "a chunked body's framing is wrong");
	return 1;
}

/* what the connection brought, in order, as far as the budget allows: 1 if the request is over (or no longer
   this one); else *used says how many bytes were taken (fewer than n only when the budget ran out) */
static int feed(struct fuji_http *h, const u8 *p, u32 n, u32 *used)
{
	struct fuji_http_x *x = h->x;
	u32 n0 = n;
	while (n) {
		if (!x->in_body) {                      /* the head, to its empty line */
			while (n) {
				if (x->head_len >= sizeof x->head) {
					fail(h, "the answer's head is too long");
					return 1;
				}
				x->head[x->head_len++] = *p++;
				n--;
				if (head_ends(x))
					break;
			}
			if (head_ends(x) && parse_head(h))
				return 1;
			continue;
		}
		if (x->mode == BODY_CLOSE || x->mode == BODY_LENGTH || x->ch_state == CH_DATA) {
			u32 k = n;
			if (x->mode != BODY_CLOSE && k > x->left)
				k = x->left;
			if (k > x->budget)
				k = (u32)x->budget;
			if (!k) {                           /* no room for the body: the rest waits */
				x->held = 1;
				break;
			}
			x->budget -= k;
			if (give(h, p, k))
				return 1;
			p += k;
			n -= k;
			if (x->mode == BODY_CLOSE)
				continue;
			x->left -= k;
			if (x->left)
				continue;
			if (x->mode == BODY_LENGTH) {
				finish(h, FUJI_ST_OK);
				return 1;
			}
			x->ch_state = CH_DATA_END;
			continue;
		}
		n--;
		if (chunk_byte(h, *p++))
			return 1;
	}
	*used = n0 - n;
	return 0;
}

/* the connection's end: the body's end, if it runs to the close. Over TLS only a close_notify ends such a
   body (clean): a bare TCP close may be somebody on the path cutting it short. */
static void at_eof(struct fuji_http *h, int clean)
{
	struct fuji_http_x *x = h->x;
	if (x->in_body && x->mode == BODY_CLOSE && clean)
		finish(h, FUJI_ST_OK);
	else
		fail_or_resume(h, clean ? "closed before the answer's end" : "closed without TLS's close_notify");
}

/* a 3xx with a Location: https only, the new host checked, at most FH_REDIRECTS of them */
static void start_redirect(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	char url[FUJI_HTTP_URL_MAX];
	const char *loc = x->location, *scheme = x->https ? "https" : "http";
	int n;
	if (!loc[0] || x->redirects >= FH_REDIRECTS) {
		fail(h, "a redirect without a Location, or too many");
		return;
	}
	if (!rt_strncasecmp(loc, "https://", 8) || !rt_strncasecmp(loc, "http://", 7))
		n = rt_snprintf(url, sizeof url, "%s", loc);
	else if (loc[0] == '/' && loc[1] == '/')
		n = rt_snprintf(url, sizeof url, "%s:%s", scheme, loc);
	else if (loc[0] == '/')
		n = rt_snprintf(url, sizeof url, "%s://%s%s", scheme, x->auth, loc);
	else {                                      /* relative: after the path's last '/' */
		const char *q, *slash = x->path;
		for (q = x->path; *q && *q != '?'; q++)
			if (*q == '/')
				slash = q;
		n = rt_snprintf(url, sizeof url, "%s://%s%.*s%s", scheme, x->auth, (int)(slash - x->path + 1), x->path, loc);
	}
	if (n <= 0 || (u32)n >= sizeof url) {
		fail(h, "a redirect's URL too long");
		return;
	}
	close_conn(x);
	memcpy(x->url, url, (u32)n + 1);
	if (parse_url(x) < 0 || !x->https || (!allow_local && fujibus_host_is_local(x->auth))) {
		fail(h, "a redirect refused (https only, no local or private addresses)");
		return;
	}
	x->redirects++;
	if (x->code == 303 || ((x->code == 301 || x->code == 302) && !strcmp(x->method, "POST"))) {
		if (strcmp(x->method, "HEAD"))
			rt_strlcpy(x->method, "GET", sizeof x->method);
		rt_free(x->body);
		x->body = NULL;
		x->body_len = 0;
	}
	resolve(h);
}

/* ---- moving bytes ---- */
static int net_send(struct fuji_http_x *x, const u8 *p, u32 n)   /* bytes taken, 0 none now, -1 failed */
{
	int r = rt_api_send(&ctx, x->fd, p, n, RT_MSG_DONTWAIT);
	if (r > 0)
		return r;
	if (r == -RT_EAGAIN)
		return 0;
	x->neterr = -r;
	return -1;
}

static int net_recv(struct fuji_http_x *x, u8 *p, u32 n)         /* bytes, 0 none now, -1 the end, -2 failed */
{
	int r = rt_api_recv(&ctx, x->fd, p, n, RT_MSG_DONTWAIT);
	if (r > 0)
		return r;
	if (r == 0)
		return -1;
	if (r == -RT_EAGAIN)
		return 0;
	x->neterr = -r;
	return -2;
}

static void io_plain(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	int r, rounds;
	while (x->req_sent < x->req_len) {
		u32 k;
		const u8 *q = req_next(x, &k);
		r = net_send(x, q, k);
		if (r < 0) {
			fail_net(h, "send");
			return;
		}
		if (!r)
			break;
		x->req_sent += (u32)r;
		x->mark = rt_now_ms();
	}
	for (rounds = 0; rounds < 16; rounds++) {
		u32 used, want = sizeof x->rx;
		if (x->rx_n) {                          /* what an earlier receive left: first */
			if (feed(h, x->rx + x->rx_at, x->rx_n, &used))
				return;
			x->rx_at += used;
			x->rx_n -= used;
			if (x->rx_n)
				return;                         /* no room for more of the body */
			continue;
		}
		if (x->in_body && x->budget < want) /* no more than there is room for (framing may leave a little behind) */
			want = (u32)x->budget;
		if (!want) {
			x->held = 1;
			return;
		}
		r = net_recv(x, x->rx, want);
		if (r == 0)
			return;
		if (r == -1) {
			at_eof(h, 1);                       /* plain http: the close is the end */
			return;
		}
		if (r < 0) {
			fail_net(h, "receive");
			return;
		}
		x->mark = rt_now_ms();
		x->rx_at = 0;
		x->rx_n = (u32)r;
	}
}

static void io_tls(struct fuji_http *h)
{
	struct fuji_http_x *x = h->x;
	br_ssl_engine_context *e = &x->tls->sc.eng;
	int rounds;
	for (rounds = 0; rounds < 32; rounds++) {
		unsigned st = br_ssl_engine_current_state(e);
		int moved = 0, r;
		size_t len;
		u8 *b;
		if (st & BR_SSL_CLOSED) {
			int err = br_ssl_engine_last_error(e);
			if (err == BR_ERR_OK) {             /* the server's close_notify */
				at_eof(h, 1);
				return;
			}
			{
				char why[40];
				rt_snprintf(why, sizeof why, "TLS error %d", err);
				/* a cut mid-body on an established connection may be resumed (a record cut short, a bad MAC
				   from a damaged one); never a certificate refused (BR_ERR_X509_*: 32 to 63) nor a fatal
				   alert either way, and never in a resume's handshake (fix round 1) */
				if (x->in_body && !(err >= 32 && err <= 63) && err < BR_ERR_RECV_FATAL_ALERT)
					fail_or_resume(h, why);
				else
					fail(h, why);
			}
			return;
		}
		if (st & BR_SSL_RECVAPP) {              /* copied out first: on_body may end the request */
			u32 used;
			b = br_ssl_engine_recvapp_buf(e, &len);
			if (len > sizeof x->rx)
				len = sizeof x->rx;
			memcpy(x->rx, b, len);
			if (feed(h, x->rx, (u32)len, &used))
				return;
			if (used) {                         /* only what was taken: the rest stays in BearSSL's buffer */
				br_ssl_engine_recvapp_ack(e, used);
				x->mark = rt_now_ms();
			}
			if (used == len)
				continue;
			/* no room for more of the body: BearSSL reads no further record until this is taken */
		}
		if (st & BR_SSL_SENDREC) {
			b = br_ssl_engine_sendrec_buf(e, &len);
			r = net_send(x, b, (u32)len);
			if (r < 0) {
				fail_net(h, "send");
				return;
			}
			if (r) {
				br_ssl_engine_sendrec_ack(e, (size_t)r);
				moved = 1;
			}
		}
		st = br_ssl_engine_current_state(e);
		if ((st & BR_SSL_SENDAPP) && x->req_sent < x->req_len) {
			u32 k;
			const u8 *q = req_next(x, &k);
			b = br_ssl_engine_sendapp_buf(e, &len);
			if (len > k)
				len = k;
			memcpy(b, q, len);
			br_ssl_engine_sendapp_ack(e, len);
			x->req_sent += (u32)len;
			if (x->req_sent == x->req_len)
				br_ssl_engine_flush(e, 0);
			moved = 1;
		}
		st = br_ssl_engine_current_state(e);
		if (st & BR_SSL_RECVREC) {
			b = br_ssl_engine_recvrec_buf(e, &len);
			r = net_recv(x, b, (u32)len);
			if (r == -1) {                      /* closed without TLS's close_notify: truncated */
				at_eof(h, 0);
				return;
			}
			if (r < 0) {
				fail_net(h, "receive");
				return;
			}
			if (r) {
				br_ssl_engine_recvrec_ack(e, (size_t)r);
				moved = 1;
			}
		}
		if (!moved)
			break;
		x->mark = rt_now_ms();
	}
}

/* ---- the calls ---- */
int fuji_http_start(struct fuji_http *h, const char *method, const char *url, const uint8_t *body, size_t len,
                    void (*on_body)(void *ctx, const uint8_t *p, size_t n), void (*on_done)(void *ctx, int status),
                    void *cbctx)
{
	struct fuji_http_x *x;
	u32 i;
	if (!h || h->state != FH_IDLE || !method || !url || strlen(url) >= FUJI_HTTP_URL_MAX || (len && !body) ||
	    len > 0x7fffffffu)
		return -1;
	for (i = 0; method[i]; i++)
		if (i >= sizeof x->method - 1 || method[i] < 'A' || method[i] > 'Z')
			return -1;
	if (!i)
		return -1;
	if (!ctx_ok) {
		if (rt_ctx_init(&ctx, FH_NFDS, NULL) < 0)
			return -1;
		ctx_ok = 1;
	}
	x = rt_zalloc(sizeof *x);
	if (!x)
		return -1;
	x->fd = -1;
	rt_strlcpy(x->method, method, sizeof x->method);
	rt_strlcpy(x->url, url, sizeof x->url);
	if (parse_url(x) < 0) {
		rt_free(x);
		return -1;
	}
	if (len) {
		x->body = rt_malloc((u32)len);
		if (!x->body) {
			rt_free(x);
			return -1;
		}
		memcpy(x->body, body, len);
		x->body_len = (u32)len;
	}
	h->x = x;
	h->on_body = on_body;
	h->on_done = on_done;
	h->ctx = cbctx;
	if (!allow_local && fujibus_host_is_local(x->auth)) {
		rt_log(RT_LOG_INFO, "fuji_http: %s refused (a local or private address)", x->auth);
		fail_later(h, "a local or private address");                          /* on_done comes from the next poll, never from here */
		return 0;
	}
	resolve(h);
	return 0;
}

void fuji_http_poll(struct fuji_http *h) { fuji_http_poll_max(h, (size_t)-1); }

void fuji_http_poll_max(struct fuji_http *h, size_t max)
{
	struct fuji_http_x *x;
	int e;
	if (!h || h->state == FH_IDLE)
		return;
	x = h->x;
	switch (h->state) {
	case FH_FAIL:                               /* a resume's lookup or connection that failed: tried again */
		fail_or_resume(h, x->why ? x->why : "?");
		return;
	case FH_WAIT:                               /* the pause before a resume: the same checks as the first request */
		if (rt_now_ms() - x->mark < x->wait_ms)
			return;
		if (!allow_local && fujibus_host_is_local(x->auth)) {
			fail(h, "a local or private address");
			return;
		}
		resolve(h);
		return;
	case FH_NET:
		if (have_servers())
			resolve(h);
		else if (rt_now_ms() - x->mark >= FH_LOOK_MS)
			fail_or_resume(h, "no name server (DHCP) in time");
		return;
	case FH_RESOLVE:
		resolved(h);
		return;
	case FH_CONNECT:
		e = so_error(x->fd);
		if (!e && ready(x->fd, 1)) {
			struct rt_sockaddr_in6 sa;
			u32 alen = sizeof sa;
			if (rt_api_getpeername(&ctx, x->fd, &sa, &alen) >= 0) {
				connected(h);
				if (h->state == FH_IO)
					fuji_http_poll_max(h, max);
				return;
			}
			e = 1;
		}
		if (e || rt_now_ms() - x->mark >= conn_limit(x)) {
			rt_log(RT_LOG_WARN, "fuji_http: %s: that connection %s after %lu ms (error %d), at %lu ms", x->host,
			       e ? "failed" : "timed out", (unsigned long)(rt_now_ms() - x->mark), e, (unsigned long)(rt_now_ms() - x->t0));
			close_conn(x);
			connect_next(h);
		}
		return;
	case FH_IO:
		x->budget = max;
		x->held = 0;
		if (x->https)
			io_tls(h);
		else
			io_plain(h);
		if (h->state != FH_IO || h->x != x)
			return;
		if (x->held) {                          /* waiting for room, not for the server: not idle, */
			x->mark = rt_now_ms();
			if (rt_now_ms() - x->free_mark >= hold_limit) {     /* but nothing delivered for minutes: nobody reads */
				fail(h, "the body was not read for the hold limit (nobody reads)");
			}
			return;
		}
		x->free_mark = rt_now_ms();             /* not held back (give() also marks every delivery) */
		/* fix round 1: a resumable body with nothing received for FH_STALL_MS while there is room (WiFi gone,
		   no RST, no close) is resumed long before the idle limit, and before Lisa Store's window runs dry */
		if (x->resumable && (x->in_body || x->resuming) && rt_now_ms() - x->mark >= FH_STALL_MS) {
			fail_or_resume(h, "nothing received for 8 s");
			return;
		}
		if (rt_now_ms() - x->mark >= FH_IDLE_MS)
			fail_or_resume(h, "nothing sent or received for 30 s");
		return;
	}
}
