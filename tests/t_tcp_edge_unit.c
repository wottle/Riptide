/*
 * Riptide - TCP edge cases from recent Linux fixes, against a scripted
 * peer (segments captured on a fake point-to-point interface, answers
 * injected with rt_tcp_input(), on the test clock):
 *   - a peer without SACK that also sends data: its pure ACKs with a
 *     newer SEG.SEQ are still duplicates, and the third one triggers fast
 *     retransmit (RFC 5681 2; Linux 11140c51df12);
 *   - an ACK of data never sent is dropped with a challenge ACK, its
 *     data not taken (RFC 9293 3.10.7.4, RFC 5961 5.2);
 *   - an in-order segment with a far too old ACK does not take the fast
 *     path: its data does not move rcv_nxt (Linux f81e6c3fb063);
 *   - an old (but acceptable) ACK carrying data refreshes TS.Recent
 *     (RFC 7323 4.3; Linux 1b92780ae4fc);
 *   - SYN-RECEIVED: an in-window RST that is not at RCV.NXT gets a
 *     challenge ACK and leaves the connection attempt alone; the exact
 *     one ends it (RFC 9293 3.10.7.4; Linux a28c4fcbf774);
 *   - the timestamp offset differs per connection, not per host pair
 *     (Linux 165573e41f2f);
 *   - closing a socket with unread received data sends a RST from the
 *     connection's own port (not port 0) at SND.NXT (RFC 2525 2.17);
 *   - the receive window never offers more than socket memory can hold
 *     below net.inet.tcp.mem_high: a reader that stops after its window
 *     grew large gets no data in its window dropped (the sender would
 *     back off its retransmission timer while the window looks open, and
 *     stay silent long after the reader drains the queue);
 *     The limit is shared by the connections that may receive, holds
 *     for small segments (a buffer each), and costs no count of socket
 *     memory per segment while memory is low; a peer that sends the
 *     smallest segments does not starve the other connections; a
 *     driver's buffer pool does not narrow the windows; a drained
 *     connection is never offered a zero window by the limit;
 *   - any SO_RCVBUF/SO_SNDBUF, even to the default size, fixes the
 *     buffer: auto-tuning leaves it alone (Linux SOCK_RCVBUF_LOCK).
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "t_tcp_common.h"
#include "../src/core/tcp.h"

#define ME   0x0a0a0001u    /* 10.10.0.1 */
#define PEER 0x0a0a0002u    /* 10.10.0.2 */
#define PEER_ISN 0x20000000u

#define F_FIN 0x01
#define F_SYN 0x02
#define F_RST 0x04
#define F_PSH 0x08
#define F_ACK 0x10

static struct rt_netif tun;
static struct rt_bufq capq;
static struct rt_sockctx ctx;

static int fake_output(struct rt_netif *nif, struct rt_buf *b, const u8 *dsthw, u16 et)
{
	(void)nif;
	(void)dsthw;
	(void)et;
	rt_bufq_tail(&capq, b);
	return 0;
}

static u8 syn_wscale;        /* nonzero: the peer's SYN offers window scaling, shift syn_wscale - 1 */

static void advance(u32 ms)
{
	while (ms) {
		u32 step = ms > 20 ? 20 : ms;
		rt_host_advance_clock(step);
		rt_lock();
		rt_stack_poll();
		rt_unlock();
		ms -= step;
	}
	rt_lock();
	rt_stack_poll();
	rt_unlock();
}

struct seg {
	u8 flags;
	u16 sport, dport;
	u32 seq, ack, len;
	u32 tsval, tsecr;
	u16 win;
	u8 ts;
};

static int take(struct seg *s)
{
	struct rt_buf *b;

	rt_lock();
	b = rt_bufq_dequeue(&capq);
	rt_unlock();
	if (!b)
		return 0;
	memset(s, 0, sizeof(*s));
	if (b->len >= 40 && (b->data[0] >> 4) == 4 && b->data[9] == RT_IPPROTO_TCP) {
		u32 ihl = (u32)(b->data[0] & 15) * 4, doff, i;
		const u8 *th = b->data + ihl;
		s->sport = rt_get_be16(th);
		s->dport = rt_get_be16(th + 2);
		s->seq = rt_get_be32(th + 4);
		s->ack = rt_get_be32(th + 8);
		doff = (u32)(th[12] >> 4) * 4;
		s->flags = th[13];
		s->win = rt_get_be16(th + 14);
		s->len = rt_get_be16(b->data + 2) - ihl - doff;
		for (i = 20; i + 1 < doff;) {
			if (th[i] == 0)
				break;
			if (th[i] == 1) {
				i++;
				continue;
			}
			if (th[i] == 8 && th[i + 1] == 10 && i + 10 <= doff) {
				s->ts = 1;
				s->tsval = rt_get_be32(th + i + 2);
				s->tsecr = rt_get_be32(th + i + 6);
			}
			if (th[i + 1] < 2)
				break;
			i += th[i + 1];
		}
	}
	rt_buf_free(b);
	return 1;
}

static void drain(void)
{
	struct seg s;
	while (take(&s))
		;
}

/* a segment from the peer; ts: add a timestamp option tsval/tsecr;
 * a SYN also carries MSS 1400 (and nothing else: no SACK, no scaling) */
static void inject(u16 sport, u16 dport, u8 flags, u32 seq, u32 ack, u32 len,
                   int ts, u32 tsval, u32 tsecr)
{
	struct rt_iphdr ip;
	u32 opt = ((flags & F_SYN) ? (syn_wscale ? 8 : 4) : 0) + (ts ? 12 : 0), o = 20;
	struct rt_buf *b = rt_buf_alloc(RT_BUF_HEADROOM, 20 + opt + len);
	u8 *th;

	if (!b)
		return;
	th = rt_buf_put(b, 20 + opt + len);
	memset(th, 0, b->len);
	rt_put_be16(th, sport);
	rt_put_be16(th + 2, dport);
	rt_put_be32(th + 4, seq);
	rt_put_be32(th + 8, ack);
	th[12] = (u8)(((20 + opt) / 4) << 4);
	th[13] = flags;
	rt_put_be16(th + 14, 65535);
	if (flags & F_SYN) {
		th[o] = 2;
		th[o + 1] = 4;
		rt_put_be16(th + o + 2, 1400);
		o += 4;
		if (syn_wscale) {
			th[o] = 1;
			th[o + 1] = 3;
			th[o + 2] = 3;
			th[o + 3] = (u8)(syn_wscale - 1);
			o += 4;
		}
	}
	if (ts) {
		th[o] = 1;
		th[o + 1] = 1;
		th[o + 2] = 8;
		th[o + 3] = 10;
		rt_put_be32(th + o + 4, tsval);
		rt_put_be32(th + o + 8, tsecr);
	}
	memset(&ip, 0, sizeof(ip));
	ip.ver_ihl = 0x45;
	ip.protocol = RT_IPPROTO_TCP;
	ip.ttl = 64;
	ip.saddr = rt_htonl(PEER);
	ip.daddr = rt_htonl(ME);
	b->flags = RT_BUFF_CSUM_OK;
	rt_lock();
	rt_tcp_input(b, &ip);
	rt_unlock();
}

static struct tcp_sock *lookup(u16 lport, u16 rport)
{
	rt_in6_addr l, r;
	struct tcp_sock *tp;

	rt_in6_set_v4mapped(&l, rt_htonl(ME));
	rt_in6_set_v4mapped(&r, rt_htonl(PEER));
	rt_lock();
	tp = tcp_lookup_established(&l, rt_htons(lport), &r, rt_htons(rport));
	rt_unlock();
	return tp;
}

/* an active open to PEER:port answered by a SYN-ACK (with timestamps
 * if ts); the SYN in *syn */
static int open_conn(u16 port, int ts, struct seg *syn)
{
	struct rt_sockaddr_in d = t_sa(PEER, port);
	int fd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);

	CHECK(fd >= 0);
	t_set_nbio(&ctx, fd, 1);
	drain();
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	advance(1);
	memset(syn, 0, sizeof(*syn));
	while (take(syn) && !(syn->dport == port && (syn->flags & F_SYN)))
		;
	CHECK(syn->dport == port && (syn->flags & F_SYN));
	inject(port, syn->sport, F_SYN | F_ACK, PEER_ISN, syn->seq + 1, 0, ts, 1000, syn->tsval);
	advance(1);
	drain();
	return fd;
}

static void close_fd(int fd)
{
	rt_api_close(&ctx, fd);
	advance(1);
	drain();
}

/* segments with payload starting at seq among the captured ones */
static int count_data_at(u32 seq)
{
	struct seg s;
	int n = 0;

	while (take(&s))
		if (s.len && s.seq == seq)
			n++;
	return n;
}

static void test_nosack_dupacks(void)
{
	static u8 data[5 * 1400];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 una, pseq = PEER_ISN + 1;
	int fd, i, acks;

	fd = open_conn(9101, 0, &syn);
	tp = lookup(syn.sport, 9101);
	CHECK(tp && !tcp_is_sack(tp));
	if (!tp)
		return;
	una = syn.seq + 1;
	memset(data, 'd', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, 1400, 0) == 1400);
	advance(1);
	drain();
	inject(9101, syn.sport, F_ACK, pseq, una + 1400, 0, 0, 0, 0);
	una += 1400;
	advance(1);
	CHECK(rt_api_send(&ctx, fd, data, 4 * 1400, 0) == 4 * 1400);
	advance(1);
	drain();
	/* segment una..una+1400 lost: three duplicate ACKs, each but the
	 * first after a little data from the peer (which we ACK) */
	for (i = 0; i < 3; i++) {
		if (i) {
			inject(9101, syn.sport, F_ACK | F_PSH, pseq, una, 10, 0, 0, 0);
			pseq += 10;
			advance(1);
			acks = 0;
			while (take(&s))
				acks += s.ack == pseq;
			CHECK(acks >= 1);
		}
		inject(9101, syn.sport, F_ACK, pseq, una, 0, 0, 0, 0);
		advance(1);
		if (i < 2)
			CHECKV(count_data_at(una) == 0, "dupack %d: early retransmit", i + 1);
	}
	CHECKV(count_data_at(una) == 1, "no fast retransmit after the third dupack (ca %u)", tp->ca_state);
	CHECK(tp->ca_state == TCP_CA_Recovery);
	close_fd(fd);
}

static void test_ack_beyond_snd_nxt(void)
{
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 rcv_nxt, ch0 = rt_tcpstat.TCPChallengeACK;
	int fd, acks = 0;

	fd = open_conn(9102, 0, &syn);
	tp = lookup(syn.sport, 9102);
	CHECK(tp != NULL);
	if (!tp)
		return;
	rcv_nxt = tp->rcv_nxt;
	/* data with an ACK of bytes we never sent */
	inject(9102, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, syn.seq + 1 + 5000, 100, 0, 0, 0);
	advance(1);
	while (take(&s))
		if (!s.len && s.ack == rcv_nxt)
			acks++;
	CHECKV(acks == 1, "challenge ACKs %d", acks);
	CHECK(rt_tcpstat.TCPChallengeACK == ch0 + 1);
	CHECK(tp->rcv_nxt == rcv_nxt);
	close_fd(fd);
}

static void test_old_ack_fast_path(void)
{
	struct seg syn;
	struct tcp_sock *tp;
	u32 rcv_nxt;
	int fd;

	fd = open_conn(9103, 0, &syn);
	tp = lookup(syn.sport, 9103);
	CHECK(tp != NULL);
	if (!tp)
		return;
	rcv_nxt = tp->rcv_nxt;
	CHECK(tp->pred_flags != 0);
	/* in order, header predicted, but the ACK is far behind snd_una
	 * (more than the peer's window): dropped with its data */
	inject(9103, syn.sport, F_ACK, PEER_ISN + 1, syn.seq + 1 - 0x100000u, 100, 0, 0, 0);
	advance(1);
	CHECKV(tp->rcv_nxt == rcv_nxt, "rcv_nxt moved by %d", (int)(tp->rcv_nxt - rcv_nxt));
	/* the same data with a proper ACK is taken */
	inject(9103, syn.sport, F_ACK, PEER_ISN + 1, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	CHECK(tp->rcv_nxt == rcv_nxt + 100);
	close_fd(fd);
}

static void test_old_ack_ts_recent(void)
{
	static u8 data[2 * 1400];
	struct seg syn, s;
	struct tcp_sock *tp;
	u32 una, rcv_nxt, echo = 0;
	int fd;

	fd = open_conn(9104, 1, &syn);
	tp = lookup(syn.sport, 9104);
	CHECK(tp && tp->rx_opt.tstamp_ok);
	if (!tp || !tp->rx_opt.tstamp_ok)
		return;
	una = syn.seq + 1;
	memset(data, 't', sizeof(data));
	CHECK(rt_api_send(&ctx, fd, data, sizeof(data), 0) == (int)sizeof(data));
	advance(1);
	drain();
	inject(9104, syn.sport, F_ACK, PEER_ISN + 1, una + sizeof(data), 0, 1, 2000, 0);
	advance(1);
	drain();
	CHECK(tp->snd_una == una + sizeof(data));
	rcv_nxt = tp->rcv_nxt;
	/* reordered: data whose ACK is older than one already taken */
	inject(9104, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, una + 1400, 50, 1, 3000, 0);
	advance(1);
	CHECK(tp->rcv_nxt == rcv_nxt + 50);
	CHECKV(tp->ts_recent == 3000, "ts_recent %u", tp->ts_recent);
	advance(500);
	while (take(&s))
		if (s.ts && s.ack == rcv_nxt + 50)
			echo = s.tsecr;
	CHECKV(echo == 3000, "echoed %u", echo);
	close_fd(fd);
}

static void test_synrecv_rst(void)
{
	struct rt_sockaddr_in a = t_sa(ME, 9105);
	struct seg s, synack;
	u32 ch0;
	int lfd, fd, acks;

	lfd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(lfd >= 0);
	t_set_nbio(&ctx, lfd, 1);
	CHECK(rt_api_bind(&ctx, lfd, &a, sizeof(a)) == 0);
	CHECK(rt_api_listen(&ctx, lfd, 4) == 0);
	drain();

	/* SYN, SYN-ACK, then an in-window RST off by 100: challenge ACK */
	inject(40001, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	CHECK(synack.ack == PEER_ISN + 1);
	ch0 = rt_tcpstat.TCPChallengeACK;
	inject(40001, 9105, F_RST, PEER_ISN + 1 + 100, 0, 0, 0, 0, 0);
	advance(1);
	acks = 0;
	while (take(&s))
		if (s.flags == F_ACK && s.ack == PEER_ISN + 1 && s.seq == synack.seq + 1)
			acks++;
	CHECKV(acks == 1, "challenge ACKs %d", acks);
	CHECK(rt_tcpstat.TCPChallengeACK == ch0 + 1);
	/* the attempt survives: the handshake completes */
	inject(40001, 9105, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 0, 0, 0);
	advance(1);
	fd = rt_api_accept(&ctx, lfd, NULL, NULL);
	CHECK(fd >= 0);
	if (fd >= 0)
		close_fd(fd);
	drain();

	/* an exact RST ends the attempt without an answer */
	inject(40002, 9105, F_SYN, PEER_ISN, 0, 0, 0, 0, 0);
	advance(1);
	memset(&synack, 0, sizeof(synack));
	while (take(&s))
		if ((s.flags & (F_SYN | F_ACK)) == (F_SYN | F_ACK))
			synack = s;
	inject(40002, 9105, F_RST, PEER_ISN + 1, 0, 0, 0, 0, 0);
	advance(1);
	acks = 0;
	while (take(&s))
		acks++;
	CHECK(acks == 0);
	inject(40002, 9105, F_ACK, PEER_ISN + 1, synack.seq + 1, 0, 0, 0, 0);
	advance(1);
	CHECK(rt_api_accept(&ctx, lfd, NULL, NULL) < 0);
	rt_api_close(&ctx, lfd);
	advance(1);
	drain();
}

static void test_ts_offset(void)
{
	rt_in6_addr l, r;
	u32 a, b, c;

	rt_in6_set_v4mapped(&l, rt_htonl(ME));
	rt_in6_set_v4mapped(&r, rt_htonl(PEER));
	a = tcp_secure_ts_off(&l, &r, rt_htons(1024), rt_htons(80));
	b = tcp_secure_ts_off(&l, &r, rt_htons(1025), rt_htons(80));
	c = tcp_secure_ts_off(&l, &r, rt_htons(1024), rt_htons(80));
	CHECK(a == c);
	CHECK(a != b);
}

static void test_close_unread_rst(void)
{
	struct seg syn, s, rst;
	struct tcp_sock *tp;
	u32 snd_nxt;
	int fd, nrst = 0;

	fd = open_conn(9106, 0, &syn);
	tp = lookup(syn.sport, 9106);
	CHECK(tp != NULL);
	if (!tp)
		return;
	/* data from the peer that the application never reads */
	inject(9106, syn.sport, F_ACK | F_PSH, PEER_ISN + 1, syn.seq + 1, 100, 0, 0, 0);
	advance(1);
	drain();
	CHECK(tp->rcvq_bytes == 100);
	snd_nxt = tp->snd_nxt;
	rt_api_close(&ctx, fd);
	advance(1);
	memset(&rst, 0, sizeof(rst));
	while (take(&s))
		if (s.flags & F_RST) {
			rst = s;
			nrst++;
		}
	CHECKV(nrst == 1, "RSTs sent %d", nrst);
	CHECKV(rst.sport == syn.sport, "RST source port %u, connection's %u", rst.sport, syn.sport);
	CHECKV(rst.dport == 9106, "RST destination port %u", rst.dport);
	CHECKV(rst.seq == snd_nxt, "RST seq %u, SND.NXT %u", rst.seq, snd_nxt);
	CHECK(lookup(syn.sport, 9106) == NULL);
	drain();
}

/* a connection the scripted peer sends to, filling the window we offer */
struct rconn {
	int fd;
	u16 port, lport;
	u32 una, pseq, edge, rcvd;
	u8 ws;
	struct tcp_sock *tp;
};

/* an active open to PEER:port with window scaling on both sides and
 * SO_RCVBUF rb (0: auto-tuned) */
static int open_scaled(struct rconn *c, u16 port, s32 rb)
{
	struct rt_sockaddr_in d = t_sa(PEER, port);
	struct seg syn;

	memset(c, 0, sizeof(*c));
	c->port = port;
	c->fd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(c->fd >= 0);
	if (rb)
		CHECK(rt_api_setsockopt(&ctx, c->fd, RT_SOL_SOCKET, RT_SO_RCVBUF, &rb, sizeof(rb)) == 0);
	t_set_nbio(&ctx, c->fd, 1);
	drain();
	CHECK(rt_api_connect(&ctx, c->fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	advance(1);
	while (take(&syn) && !(syn.dport == port && (syn.flags & F_SYN)))
		;
	CHECK(syn.dport == port && (syn.flags & F_SYN));
	syn_wscale = 1 + 7;
	inject(port, syn.sport, F_SYN | F_ACK, PEER_ISN, syn.seq + 1, 0, 0, 0, 0);
	syn_wscale = 0;
	advance(1);
	drain();
	c->lport = syn.sport;
	c->tp = lookup(syn.sport, port);
	CHECK(c->tp != NULL);
	if (!c->tp)
		return -1;
	c->ws = c->tp->rx_opt.rcv_wscale;
	c->una = syn.seq + 1;
	c->pseq = PEER_ISN + 1;
	c->edge = c->pseq + c->tp->rcv_wnd;
	return 0;
}

/* the peer sends segments of seglen up to the right edge of each
 * connection's window (at most max each); the edges from our ACKs */
static u32 fill_windows(struct rconn *c, int n, u32 seglen, int max)
{
	struct seg s;
	u32 sent = 0;
	int i, k;

	for (i = 0; i < n; i++)
		for (k = 0; k < max && rt_seq_before(c[i].pseq + seglen, c[i].edge + 1); k++) {
			inject(c[i].port, c[i].lport, F_ACK, c[i].pseq, c[i].una, seglen, 0, 0, 0);
			c[i].pseq += seglen;
			sent += seglen;
		}
	advance(1);
	while (take(&s))
		for (i = 0; i < n; i++)
			if (s.sport == c[i].lport && (s.flags & F_ACK) &&
			    rt_seq_after(s.ack + ((u32)s.win << c[i].ws), c[i].edge))
				c[i].edge = s.ack + ((u32)s.win << c[i].ws);
	return sent;
}

static void read_all(struct rconn *c, int n)
{
	static u8 buf[16384];
	int i, r;

	for (i = 0; i < n; i++)
		while ((r = rt_api_recv(&ctx, c[i].fd, buf, sizeof(buf), 0)) > 0)
			c[i].rcvd += (u32)r;
}

static u32 mem_drops(void)
{
	return rt_tcpstat.TCPMemLimitDrops + rt_tcpstat.TCPRcvQDrop + rt_tcpstat.TCPOFODrop;
}

/* n connections with 256 KB buffers and 128 KB of socket memory (the
 * Lisa card's numbers, halved): their readers read while the windows
 * open wide, then stop, and the peer fills what is offered, no more */
static void window_within_memory(int n, u32 seglen, u16 port0, u32 wide, u32 after)
{
	struct rconn c[4];
	u32 drops0 = mem_drops(), most = 0, open = 0, least;
	s32 lo = sysctl_tcp_mem_low, pr = sysctl_tcp_mem_pressure, hi = sysctl_tcp_mem_high;
	int i, k, still = 0, ok = 1;

	sysctl_tcp_mem_low = 64;
	sysctl_tcp_mem_pressure = 96;
	sysctl_tcp_mem_high = 128;
	advance(1000);          /* the connections of the tests before are idle */
	for (i = 0; i < n; i++)
		if (open_scaled(&c[i], (u16)(port0 + i), 262144) < 0)
			ok = 0;
	if (!ok)
		goto out;
	for (k = 0; k < 400; k++) {
		fill_windows(c, n, seglen, 40);
		read_all(c, n);
		advance(1);
		fill_windows(c, n, seglen, 0);         /* the windows after the reads */
		for (i = 0, open = 0, least = ~0u; i < n; i++) {
			open += c[i].edge - c[i].pseq;
			least = RT_MIN(least, c[i].rcvd);
		}
		if (open >= 160000u && least >= 81920u)
			break;          /* downloads under way, not just opened */
	}
	CHECKV(open >= wide, "%d connections, %lu-byte segments: the windows opened to %lu only", n,
	       (unsigned long)seglen, (unsigned long)open);
	for (k = 0; k < 2000 && still < 5; k++) {
		still = fill_windows(c, n, seglen, 40) ? 0 : still + 1;
		if (tcp_mem_used() > most)
			most = tcp_mem_used();
	}
	printf("window within memory, %d connection(s), %lu-byte segments: up to %lu KB of socket memory "
	       "(high %ld KB), drops %lu\n", n, (unsigned long)seglen, (unsigned long)(most >> 10),
	       (long)sysctl_tcp_mem_high, (unsigned long)(mem_drops() - drops0));
	CHECKV(mem_drops() == drops0, "%d connections, %lu-byte segments: %lu segments in the offered windows dropped",
	       n, (unsigned long)seglen, (unsigned long)(mem_drops() - drops0));
	for (i = 0; i < n; i++) {
		CHECKV(c[i].tp->rcv_nxt == c[i].pseq, "conn %d: rcv_nxt behind what was sent in the window by %lu", i,
		       (unsigned long)(c[i].pseq - c[i].tp->rcv_nxt));
		CHECKV(c[i].edge - c[i].pseq < seglen, "conn %d: the window stayed %lu bytes open", i,
		       (unsigned long)(c[i].edge - c[i].pseq));
	}
	/* the readers drain it all: window updates open the windows again
	 * (the peer's window probes for those that read while the others
	 * still held the memory) */
	read_all(c, n);
	advance(1);
	for (i = 0; i < n; i++)
		inject(c[i].port, c[i].lport, F_ACK, c[i].pseq - 1, c[i].una, 0, 0, 0, 0);
	fill_windows(c, n, seglen, 0);
	for (i = 0; i < n; i++) {
		CHECKV(c[i].edge - c[i].pseq >= after, "conn %d: after the read the window is %lu", i,
		       (unsigned long)(c[i].edge - c[i].pseq));
		CHECK(c[i].rcvd == c[i].tp->rcv_nxt - (PEER_ISN + 1));
	}
out:
	for (i = 0; i < n; i++)
		if (c[i].fd >= 0)
			close_fd(c[i].fd);
	sysctl_tcp_mem_low = lo;
	sysctl_tcp_mem_pressure = pr;
	sysctl_tcp_mem_high = hi;
}

static void test_window_within_memory(void)
{
	window_within_memory(1, 1400, 9107, 40000, 49152);
	/* several downloads share what is left, rather than each being
	 * offered all of it */
	window_within_memory(3, 1400, 9110, 30000, 16384);
	/* small segments (one TLS record each, a small MSS) may take a
	 * buffer each: more memory a byte, so a smaller window */
	window_within_memory(1, 300, 9114, 8000, 8000);
}

/* a peer that sends the smallest segments makes its window look costly;
 * that must not starve the other connections while memory is free */
static void test_window_small_segment_peer(void)
{
	struct rconn c[2];
	s32 lo = sysctl_tcp_mem_low, pr = sysctl_tcp_mem_pressure, hi = sysctl_tcp_mem_high;
	u32 most = 0;
	int k;

	sysctl_tcp_mem_low = 64;
	sysctl_tcp_mem_pressure = 96;
	sysctl_tcp_mem_high = 128;
	advance(1000);
	if (open_scaled(&c[0], 9121, 262144) == 0 && open_scaled(&c[1], 9122, 262144) == 0) {
		for (k = 0; k < 300; k++) {
			fill_windows(&c[1], 1, 88, 40);         /* the small-segment peer */
			fill_windows(&c[0], 1, 1400, 40);
			read_all(c, 2);
			advance(1);
			fill_windows(c, 2, 1400, 0);            /* the windows after the reads */
			if (k >= 200 && c[0].edge - c[0].pseq > most)
				most = c[0].edge - c[0].pseq;
		}
		printf("a small-segment peer alongside: the other window up to %lu, socket memory %lu KB\n",
		       (unsigned long)most, (unsigned long)(tcp_mem_used() >> 10));
		CHECKV(most >= 32768u, "the small-segment peer starved the other window to %lu", (unsigned long)most);
		close_fd(c[0].fd);
		close_fd(c[1].fd);
	}
	sysctl_tcp_mem_low = lo;
	sysctl_tcp_mem_pressure = pr;
	sysctl_tcp_mem_high = hi;
}

/* packet buffers that are not a socket's (a driver's receive pool, half
 * of mem_high or more on an Amiga) do not narrow the windows */
static void test_window_ignores_driver_pools(void)
{
	static struct rt_buf *pool[72];
	struct rconn c;
	s32 lo = sysctl_tcp_mem_low, pr = sysctl_tcp_mem_pressure, hi = sysctl_tcp_mem_high;
	u32 open = 0;
	int k, np = 0;

	sysctl_tcp_mem_low = 64;
	sysctl_tcp_mem_pressure = 96;
	sysctl_tcp_mem_high = 128;
	advance(1000);
	rt_lock();
	while (np < 72 && rt_buf_bytes_total() < (120u << 10) && (pool[np] = rt_buf_alloc(0, 1700)) != NULL)
		np++;
	rt_unlock();
	if (open_scaled(&c, 9123, 262144) == 0) {
		for (k = 0; k < 200; k++) {
			fill_windows(&c, 1, 1400, 40);
			read_all(&c, 1);
			advance(1);
			fill_windows(&c, 1, 1400, 0);
			if (c.edge - c.pseq > open)
				open = c.edge - c.pseq;
		}
		printf("a driver pool of %lu KB: the window opened to %lu (socket memory %lu KB)\n",
		       (unsigned long)(rt_buf_bytes_total() >> 10), (unsigned long)open,
		       (unsigned long)(tcp_mem_used() >> 10));
		CHECKV(open >= 40000u, "with %d pool buffers held the window opened to %lu only", np, (unsigned long)open);
		close_fd(c.fd);
	}
	rt_lock();
	while (np > 0)
		rt_buf_free(pool[--np]);
	rt_unlock();
	sysctl_tcp_mem_low = lo;
	sysctl_tcp_mem_pressure = pr;
	sysctl_tcp_mem_high = hi;
}

/* a drained connection is never offered a zero window by the memory
 * limit: with the memory taken (here by buffers allocated since the last
 * count, as an Amiga's other traffic might), it still offers its own
 * minimum, below full_space / 16 (a zero window would wait for the
 * peer's backed-off probes) */
static void test_window_drained_never_zero(void)
{
	static struct rt_buf *pool[96];
	struct rconn c;
	s32 lo = sysctl_tcp_mem_low, pr = sysctl_tcp_mem_pressure, hi = sysctl_tcp_mem_high;
	u32 fresh = 0, full = 0, bufs = 0;
	int k, np = 0;

	sysctl_tcp_mem_low = 64;
	sysctl_tcp_mem_pressure = 96;
	sysctl_tcp_mem_high = 128;
	advance(1000);
	if (open_scaled(&c, 9124, 262144) == 0) {
		for (k = 0; k < 100 && c.rcvd < 81920u; k++) {
			fill_windows(&c, 1, 1400, 40);
			read_all(&c, 1);
			advance(1);
		}
		read_all(&c, 1);
		CHECK(c.tp->rcvq_bytes == 0 && c.tp->ofo_bytes == 0);
		rt_lock();
		tcp_mem_used();         /* counted now: the buffers below come after */
		while (np < 96 && rt_buf_bytes_total() < (136u << 10) && (pool[np] = rt_buf_alloc(0, 1700)) != NULL)
			np++;
		bufs = rt_buf_bytes_total();
		fresh = __tcp_select_window(c.tp);
		full = RT_MIN(c.tp->window_clamp, tcp_full_space(c.tp));
		while (np > 0)
			rt_buf_free(pool[--np]);
		rt_unlock();
		printf("a drained connection (full space %lu), %lu KB in buffers: it would offer %lu\n",
		       (unsigned long)full, (unsigned long)(bufs >> 10), (unsigned long)fresh);
		CHECKV(fresh >= 1400u && fresh < full / 16u, "the drained connection would offer %lu", (unsigned long)fresh);
		close_fd(c.fd);
	}
	sysctl_tcp_mem_low = lo;
	sysctl_tcp_mem_pressure = pr;
	sysctl_tcp_mem_high = hi;
}

/* the memory limit costs nothing while memory is low: a connection with
 * a buffer as large as mem_high does not count socket memory for every
 * segment (at most once a millisecond) */
static void test_window_limit_cheap(void)
{
	struct rconn c;
	s32 lo = sysctl_tcp_mem_low, pr = sysctl_tcp_mem_pressure, hi = sysctl_tcp_mem_high;
	u32 w0;

	sysctl_tcp_mem_low = 64;
	sysctl_tcp_mem_pressure = 96;
	sysctl_tcp_mem_high = 128;
	if (open_scaled(&c, 9118, 262144) == 0) {
		int k;
		w0 = tcp_mem_walks;
		/* 400 segments (560 KB), read as they come: 10 milliseconds */
		for (k = 0; k < 10; k++) {
			fill_windows(&c, 1, 1400, 40);
			read_all(&c, 1);
		}
		CHECKV(tcp_mem_walks - w0 <= 30, "socket memory counted %lu times for 400 segments",
		       (unsigned long)(tcp_mem_walks - w0));
		printf("window limit: socket memory counted %lu times for 400 segments in 10 ms\n",
		       (unsigned long)(tcp_mem_walks - w0));
		close_fd(c.fd);
	}
	sysctl_tcp_mem_low = lo;
	sysctl_tcp_mem_pressure = pr;
	sysctl_tcp_mem_high = hi;
}

static void test_rcvbuf_default_locks(void)
{
	struct rt_sockaddr_in d = t_sa(PEER, 9108);
	s32 rb = 0, sb = 0;
	u32 l = sizeof(rb);
	struct seg syn;
	struct tcp_sock *tp;
	int fd;

	fd = rt_api_socket(&ctx, RT_AF_INET, RT_SOCK_STREAM, 0);
	CHECK(fd >= 0);
	CHECK(rt_api_getsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_RCVBUF, &rb, &l) == 0);
	l = sizeof(sb);
	CHECK(rt_api_getsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_SNDBUF, &sb, &l) == 0);
	/* the sizes it already has */
	CHECK(rt_api_setsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_RCVBUF, &rb, sizeof(rb)) == 0);
	CHECK(rt_api_setsockopt(&ctx, fd, RT_SOL_SOCKET, RT_SO_SNDBUF, &sb, sizeof(sb)) == 0);
	t_set_nbio(&ctx, fd, 1);
	drain();
	CHECK(rt_api_connect(&ctx, fd, &d, sizeof(d)) == -RT_EINPROGRESS);
	advance(1);
	while (take(&syn) && !(syn.dport == 9108 && (syn.flags & F_SYN)))
		;
	inject(9108, syn.sport, F_SYN | F_ACK, PEER_ISN, syn.seq + 1, 0, 0, 0, 0);
	advance(1);
	drain();
	tp = lookup(syn.sport, 9108);
	CHECK(tp != NULL);
	if (tp) {
		CHECKV(tp->rcvbuf_locked && tp->rcvbuf == (u32)rb, "SO_RCVBUF %ld: locked %u, rcvbuf %lu", (long)rb,
		       tp->rcvbuf_locked, (unsigned long)tp->rcvbuf);
		CHECKV(tp->sndbuf_locked && tp->sndbuf == (u32)sb, "SO_SNDBUF %ld: locked %u, sndbuf %lu", (long)sb,
		       tp->sndbuf_locked, (unsigned long)tp->sndbuf);
	}
	close_fd(fd);
}

/* the lock holds: a fast reader does not grow a buffer set to its
 * default size, as it grows one left alone */
static u32 rcvbuf_after_fast_reads(u16 port, s32 rb)
{
	struct rconn c;
	u32 got = 0;
	int k;

	if (open_scaled(&c, port, rb) < 0)
		return 0;
	for (k = 0; k < 300; k++) {
		fill_windows(&c, 1, 1400, 40);
		read_all(&c, 1);
		advance(2);
	}
	got = c.tp->rcvbuf;
	close_fd(c.fd);
	return got;
}

static void test_rcvbuf_lock_holds(void)
{
	u32 free_buf = rcvbuf_after_fast_reads(9119, 0), locked = rcvbuf_after_fast_reads(9120, 65536);

	printf("a fast reader: rcvbuf %lu auto-tuned, %lu with SO_RCVBUF 65536 (the default)\n",
	       (unsigned long)free_buf, (unsigned long)locked);
	CHECKV(free_buf > 65536u, "the control did not grow: %lu", (unsigned long)free_buf);
	CHECKV(locked == 65536u, "SO_RCVBUF 65536 grew to %lu", (unsigned long)locked);
}

int main(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
	alarm(120);
	CHECK(rt_init() == 0);
	rt_bufq_init(&capq);
	memset(&tun, 0, sizeof(tun));
	rt_strlcpy(tun.name, "tun0", sizeof(tun.name));
	tun.type = RT_IFT_PTP;
	tun.flags = RT_IFF_POINTOPOINT;
	tun.mtu = 1500;
	tun.link_output = fake_output;
	rt_lock();
	CHECK(rt_netif_add(&tun) == 0);
	rt_netif_set_addr(&tun, rt_htonl(ME), rt_htonl(0xffffff00u), rt_htonl(PEER));
	rt_netif_up(&tun);
	rt_unlock();
	rt_ctx_init(&ctx, 16, NULL);

	test_nosack_dupacks();
	test_ack_beyond_snd_nxt();
	test_old_ack_fast_path();
	test_old_ack_ts_recent();
	test_synrecv_rst();
	test_ts_offset();
	test_close_unread_rst();
	test_window_within_memory();
	test_window_limit_cheap();
	test_window_small_segment_peer();
	test_window_ignores_driver_pools();
	test_window_drained_never_zero();
	test_rcvbuf_default_locks();
	test_rcvbuf_lock_holds();

	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
