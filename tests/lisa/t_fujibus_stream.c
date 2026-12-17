/*
 * t_fujibus_stream.c - the N: answer streamed through a bounded window (fujibus.c, 16 December 2026).
 *
 * The host here is a streaming one (it has http_cancel and asks fujibus_http_room before each piece), as
 * Riptide's card is.  The Lisa's side reads as Lisa Store does (LSTORE-FETCH.TEXT, FtStep): OPEN, STATUS,
 * READs of at most 256 bytes until all it was told is read, STATUS again, and the end when STATUS says
 * nothing is waiting.
 * Build and run: make -f Makefile.lisa check, which does
 *   cc -std=gnu99 -Wall -Wextra -fsanitize=address,undefined -g -Isrc/lisa -o build/lisa/t_fujibus_stream tests/lisa/t_fujibus_stream.c src/lisa/fujibus.c
 *
 * SPDX-License-Identifier: GPL-2.0-only
 */
#include "fujibus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static int started, cancels, disk;
static char lastmethod[8];
static int hs(void *c, const char *m, const char *u, const uint8_t *b, size_t n)
{ (void)c; (void)u; (void)b; (void)n; started++; snprintf(lastmethod, sizeof lastmethod, "%s", m); return 0; }
static char lastlog[4096];
static void lg(void *c, const char *m)
{ (void)c; if (strlen(lastlog) + strlen(m) + 2 < sizeof lastlog) { strcat(lastlog, m); strcat(lastlog, "\n"); } }
static int dp(void *c) { (void)c; return disk; }
static int mbegin(void *c, const char *name, uint32_t total) { (void)c; (void)name; (void)total; return 0; }
static int mdata(void *c, const uint8_t *p, size_t n) { (void)c; (void)p; (void)n; return 0; }
static int mends;
static int mend(void *c, int ok) { (void)c; (void)ok; mends++; return 0; }
static int ej(void *c) { (void)c; return 0; }
static void hc(void *c) { (void)c; cancels++; }
static const fujibus_host_t H = {hs, lg, dp, mbegin, mdata, mend, ej, 0, hc};

static void send_pkt(fujibus_t *fb, uint8_t dev, uint8_t cmd, uint8_t desc, const uint8_t *par, int np, const char *pl, int pln)
{
  uint8_t p[1100]; int n = 6, i;
  p[0] = dev; p[1] = cmd; p[4] = 0; p[5] = desc;
  if (np) memcpy(p + 6, par, np);
  n += np;
  if (pln) memcpy(p + n, pl, pln);
  n += pln; p[2] = n & 255; p[3] = n >> 8; p[4] = fujibus_checksum(p, n);
  fujibus_rx_byte(fb, 0xC0);
  for (i = 0; i < n; i++)
  {
    if (p[i] == 0xC0) { fujibus_rx_byte(fb, 0xDB); fujibus_rx_byte(fb, 0xDC); }
    else if (p[i] == 0xDB) { fujibus_rx_byte(fb, 0xDB); fujibus_rx_byte(fb, 0xDD); }
    else fujibus_rx_byte(fb, p[i]);
  }
  fujibus_rx_byte(fb, 0xC0);
}
static uint8_t pk[2000];
/* the reply waiting for the Lisa, decoded into pk: its length, 0 if there is none */
static int reply(fujibus_t *fb)
{
  static uint8_t f[4000]; int n = 0, b, m = 0, esc = 0, i;
  while ((b = fujibus_tx_pop(fb)) >= 0) { assert(n < (int)sizeof f); f[n++] = (uint8_t)b; }
  if (!n) return 0;
  assert(n >= 2 && f[0] == 0xC0 && f[n - 1] == 0xC0);
  for (i = 1; i < n - 1; i++) { uint8_t c = f[i]; if (esc) { c = c == 0xDC ? 0xC0 : 0xDB; esc = 0; } else if (c == 0xDB) { esc = 1; continue; } pk[m++] = c; }
  return m;
}
static void open_get(fujibus_t *fb, const char *url)
{ uint8_t par[2] = {4, 0}; send_pkt(fb, 0x71, 0x4F, 2, par, 2, url, (int)strlen(url) + 1); }
static void status(fujibus_t *fb) { send_pkt(fb, 0x71, 0x53, 0, 0, 0, 0, 0); }
static void readn(fujibus_t *fb, unsigned n) { uint8_t par[2] = {(uint8_t)n, (uint8_t)(n >> 8)}; send_pkt(fb, 0x71, 0x52, 2, par, 2, 0, 0); }
static void closeu(fujibus_t *fb) { send_pkt(fb, 0x71, 0x43, 0, 0, 0, 0, 0); }
static unsigned waiting_of(void) { return pk[6] | (pk[7] << 8); }

static uint32_t rng = 12345;
static uint32_t rnd(void) { rng = rng * 1103515245u + 12345u; return (rng >> 8) & 0xFFFFFF; }

static size_t held(const fujibus_t *fb) { return fb->data_len - fb->pos; }

/* the host's side: up to max bytes of the answer, in random pieces, never more than the responder has room for */
static size_t fed;
static void host_feed(fujibus_t *fb, const uint8_t *ans, size_t total, size_t max)
{
  while (max && fed < total)
  {
    size_t room = fujibus_http_room(fb), k = rnd() % 3000 + 1;
    if (!room) return;
    if (k > room) k = room;
    if (k > max) k = max;
    if (k > total - fed) k = total - fed;
    fujibus_http_body(fb, ans + fed, k);
    fed += k;
    max -= k;
    assert(held(fb) <= FUJI_N_WINDOW && fb->data_cap <= FUJI_N_WINDOW);
  }
}

/* a whole answer of total bytes, read as Lisa Store reads it; slow: the network gives little at a time */
static void stream_one(const uint8_t *ans, size_t total, int slow)
{
  fujibus_t fb; static uint8_t got[1200000]; size_t got_len = 0; int m, ends = 0, held_statuses = 0, done = 0;
  unsigned wait = 0;
  fujibus_init(&fb, &H, 0);
  fed = 0; started = 0; cancels = 0;
  open_get(&fb, "N1:HTTPS://example.com/bundle");
  assert(started == 1 && reply(&fb) == 0);
  /* the OPEN's reply waits until the window is full (or the answer is whole) */
  while (fed < FUJI_N_WINDOW)
  {
    assert(reply(&fb) == 0);
    host_feed(&fb, ans, total, 1000);
  }
  assert(fujibus_http_room(&fb) == 0); /* full: the host must stop taking the body */
  m = reply(&fb); assert(m == 6 && pk[1] == 6);
  status(&fb); m = reply(&fb);
  assert(m == 10 && pk[1] == 6 && waiting_of() == FUJI_N_WINDOW && pk[8] == 1 && pk[9] == 1);
  wait = waiting_of();
  for (;;)
  {
    /* READs of at most 256 until all that STATUS said is read, the network giving some meanwhile */
    while (wait)
    {
      unsigned want = wait > 256 ? 256 : wait;
      size_t before = fujibus_http_room(&fb);
      readn(&fb, want); m = reply(&fb);
      assert(m == 6 + (int)want && pk[1] == 6);
      assert(fujibus_http_room(&fb) == before + want || fed == total); /* a READ makes room */
      memcpy(got + got_len, pk + 6, want); got_len += want; wait -= want;
      if (rnd() % 4 == 0) host_feed(&fb, ans, total, slow ? rnd() % 300 : rnd() % 20000);
    }
    status(&fb); m = reply(&fb);
    if (!m) /* nothing waiting and more to come: the answer is held until bytes (or the end) come */
    {
      held_statuses++;
      assert(held(&fb) == 0 && fed < total + 1);
      if (fed < total) host_feed(&fb, ans, total, slow ? rnd() % 300 + 1 : rnd() % 20000 + 1);
      else if (!done) { fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); done = 1; }
      m = reply(&fb);
      assert(m == 10);
    }
    else if (fed == total && !done && rnd() % 2) /* the end may also come between STATUSes */
    { fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); done = 1; assert(reply(&fb) == 0); }
    assert(m == 10 && pk[1] == 6);
    wait = waiting_of();
    if (!wait)
    {
      assert(pk[9] == 136 && pk[8] == 0 && done && got_len == total); /* the end, once everything was read */
      ends++;
      break;
    }
    assert(pk[9] == 1 && (pk[8] == 1 || done));   /* connected while more may come */
    if (fed == total && !done && rnd() % 3 == 0) { fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); done = 1; assert(reply(&fb) == 0); }
  }
  assert(ends == 1 && got_len == total && !memcmp(got, ans, total));
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 136); /* and stays so */
  closeu(&fb); m = reply(&fb); assert(m == 6 && pk[1] == 6);
  assert(cancels == 0);
  printf("streamed %zu bytes byte-exact (%s network, %d STATUS answers held)\n", total, slow ? "slow" : "fast", held_statuses);
  fujibus_free(&fb);
}

/* Lisa Store's pace at 19,200 baud (16 December 2026): a READ of 256 and its 266-byte reply take about 140 ms, a
 * STATUS once all it said is read; the network fills the window at once, except for gap_ms after cut_at bytes (the
 * card resuming a GET cut short: fuji_http.c says nothing to the responder meanwhile).  0 if the Lisa read the whole
 * answer byte-exact and its end (136); -1 if a STATUS said "0 waiting" before it (Lisa Store's end: the download
 * "did not arrive whole"). */
static int lisastore_pace(const uint8_t *ans, size_t total, size_t cut_at, uint32_t gap_ms, int verbose)
{
  fujibus_t fb; static uint8_t got[300000]; size_t got_len = 0; uint32_t t = 5000000u, gap_end = 0;
  int m, done = 0, r = 0; unsigned wait;
  fujibus_init(&fb, &H, 0);
  fb.verbose = verbose;
  fujibus_poll(&fb, t);
  fed = 0;
  open_get(&fb, "N1:HTTPS://example.com/bundle.lsb");
#define NET() do { \
    if (!gap_end && fed < cut_at) host_feed(&fb, ans, total, cut_at - fed); \
    if (!gap_end && fed >= cut_at) gap_end = t + gap_ms; \
    if (gap_end && t >= gap_end) host_feed(&fb, ans, total, total); \
    if (fed == total && !done) { fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); done = 1; } } while (0)
  NET();
  m = reply(&fb); assert(m == 6 && pk[1] == 6);
  for (;;)
  {
    status(&fb); m = reply(&fb);
    while (!m) /* held: the card's turns go on */
    {
      t += 100; fujibus_poll(&fb, t); NET(); m = reply(&fb);
    }
    assert(m == 10 && pk[1] == 6);
    wait = waiting_of();
    if (!wait) { r = pk[9] == 136 && got_len == total && !memcmp(got, ans, total) ? 0 : -1; break; }
    while (wait)
    {
      unsigned want = wait > 256 ? 256 : wait;
      readn(&fb, want); t += 140; fujibus_poll(&fb, t);
      m = reply(&fb); assert(m == 6 + (int)want && pk[1] == 6);
      memcpy(got + got_len, pk + 6, want); got_len += want; wait -= want;
      NET();
    }
  }
#undef NET
  closeu(&fb); reply(&fb);
  fujibus_free(&fb);
  return r;
}

int main(void)
{
  static uint8_t ans[1048576 + 4321];
  fujibus_t fb; int m; size_t i;
  for (i = 0; i < sizeof ans; i++) ans[i] = (uint8_t)((i * 131 + (i >> 11)) & 255);
  ans[7] = 0xC0; ans[8] = 0xDB;

  /* a window that is small enough for programs that read the count as a 16-bit integer */
  assert(FUJI_N_WINDOW <= 32767);

  /* the big answer, fast and slow networks */
  stream_one(ans, sizeof ans, 0);
  stream_one(ans, 300000, 1);
  /* just over the window, and exactly the window (an answer the size of the window is whole at the OPEN) */
  stream_one(ans, FUJI_N_WINDOW + 1, 0);

  fujibus_init(&fb, &H, 0);
  /* nothing in flight: the host may hand over anything (it is dropped) */
  assert(fujibus_http_room(&fb) >= FUJI_MEDIA_MAX);

  /* a small answer: exactly as before (the OPEN's reply after the whole answer, STATUS 0 in byte 2) */
  open_get(&fb, "N1:HTTPS://example.com/small"); assert(reply(&fb) == 0);
  assert(fujibus_http_room(&fb) == FUJI_N_WINDOW);
  fujibus_http_body(&fb, ans, 100); assert(reply(&fb) == 0);
  fujibus_http_body(&fb, ans + 100, 200); assert(reply(&fb) == 0);
  fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); m = reply(&fb); assert(m == 6 && pk[1] == 6);
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 300 && pk[8] == 0 && pk[9] == 1);
  readn(&fb, 256); m = reply(&fb); assert(m == 262 && !memcmp(pk + 6, ans, 256));
  readn(&fb, 45); m = reply(&fb); assert(pk[1] == 0x15); /* more than is waiting */
  readn(&fb, 44); m = reply(&fb); assert(m == 50 && !memcmp(pk + 6, ans + 256, 44));
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 136);
  closeu(&fb); reply(&fb);

  /* a failure mid-stream: 207 at once, nothing stale; CLOSE is NAKed as after any failed transfer */
  started = cancels = 0; fed = 0;
  open_get(&fb, "N1:HTTPS://example.com/cut");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); m = reply(&fb); assert(m == 6 && pk[1] == 6);
  status(&fb); m = reply(&fb); assert(waiting_of() == FUJI_N_WINDOW && pk[9] == 1);
  readn(&fb, 256); reply(&fb);
  host_feed(&fb, ans, sizeof ans, 256);
  lastlog[0] = 0;
  fujibus_http_done(&fb, FUJI_ST_NOCONN, NULL, 0); assert(reply(&fb) == 0);
  /* 17 December 2026: the log says what the failure took from the Lisa (the bytes it had not read yet) */
  assert(strstr(lastlog, "HTTP done: status 207 in the middle of the answer: 32767 unread bytes dropped"));
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[8] == 0 && pk[9] == 207);
  readn(&fb, 1); m = reply(&fb); assert(pk[1] == 0x15);
  fujibus_http_body(&fb, ans, 500); /* late: ignored */
  assert(held(&fb) == 0);
  closeu(&fb); m = reply(&fb); assert(pk[1] == 0x15);
  assert(cancels == 0); /* it had ended: nothing to cancel */
  /* the next answer starts clean */
  open_get(&fb, "N1:HTTPS://example.com/next");
  fujibus_http_body(&fb, (const uint8_t *)"fresh", 5); fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); reply(&fb);
  status(&fb); m = reply(&fb); assert(waiting_of() == 5 && pk[9] == 1);
  readn(&fb, 5); m = reply(&fb); assert(m == 11 && !memcmp(pk + 6, "fresh", 5));
  closeu(&fb); reply(&fb);

  /* a failure while a STATUS is held: the STATUS answers 207 */
  fed = 0; open_get(&fb, "N1:HTTPS://example.com/cut2");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
  status(&fb); reply(&fb);
  for (i = 0; i < FUJI_N_WINDOW / 256; i++) { readn(&fb, 256); reply(&fb); }
  readn(&fb, FUJI_N_WINDOW % 256); reply(&fb);
  status(&fb); assert(reply(&fb) == 0); /* held */
  fujibus_http_done(&fb, FUJI_ST_NOCONN, NULL, 0); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 207);
  closeu(&fb); reply(&fb);

  /* CLOSE mid-stream: the host's request is cancelled; whatever it still sends is not the next answer */
  cancels = 0; fed = 0; open_get(&fb, "N1:HTTPS://example.com/abandon");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
  status(&fb); reply(&fb);
  readn(&fb, 100); reply(&fb);
  closeu(&fb); m = reply(&fb); assert(m == 6 && pk[1] == 6 && cancels == 1);
  fujibus_http_body(&fb, ans, 77); fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); assert(reply(&fb) == 0);
  open_get(&fb, "N1:HTTPS://example.com/after"); assert(reply(&fb) == 0);
  fujibus_http_body(&fb, (const uint8_t *)"ok", 2); fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); reply(&fb);
  status(&fb); m = reply(&fb); assert(waiting_of() == 2);
  closeu(&fb); reply(&fb); assert(cancels == 1);

  /* a held STATUS, then the Lisa gives up and sends CLOSE: the CLOSE is answered (no stale STATUS reply) */
  cancels = 0; fed = 0; open_get(&fb, "N1:HTTPS://example.com/stall");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
  status(&fb); reply(&fb);
  for (i = 0; i < FUJI_N_WINDOW / 256; i++) { readn(&fb, 256); reply(&fb); }
  readn(&fb, FUJI_N_WINDOW % 256); reply(&fb);
  status(&fb); assert(reply(&fb) == 0);
  closeu(&fb); m = reply(&fb); assert(m == 6 && pk[0] == 0x71 && pk[1] == 6 && cancels == 1);
  fujibus_http_body(&fb, ans, 10); assert(reply(&fb) == 0);

  /* a held STATUS is answered after FUJI_STATUS_HOLD_MS at most (fix round 1): "0 waiting, connected, status 1",
   * which a streaming client (LisaChat) takes as "poll again"; bytes that come sooner are answered at once */
  {
    uint32_t t = 1000000u;
    cancels = 0; fed = 0; fujibus_poll(&fb, t); open_get(&fb, "N1:HTTPS://example.com/pause");
    host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
    status(&fb); reply(&fb);
    for (i = 0; i < FUJI_N_WINDOW / 256; i++) { readn(&fb, 256); reply(&fb); }
    readn(&fb, FUJI_N_WINDOW % 256); reply(&fb);
    status(&fb); assert(reply(&fb) == 0);                       /* held */
    t += 1000; fujibus_poll(&fb, t); assert(reply(&fb) == 0);   /* still held at 1 s */
    fujibus_http_body(&fb, ans, 10); m = reply(&fb);            /* bytes: answered at once */
    assert(m == 10 && waiting_of() == 10 && pk[8] == 1 && pk[9] == 1);
    readn(&fb, 10); reply(&fb);
    t += 50; fujibus_poll(&fb, t);
    status(&fb); assert(reply(&fb) == 0);                       /* held again, from now */
    t += FUJI_STATUS_HOLD_MS - 1; fujibus_poll(&fb, t); assert(reply(&fb) == 0);
    t += 1; fujibus_poll(&fb, t); m = reply(&fb);              /* the limit: 0 waiting, connected, status 1 */
    assert(m == 10 && pk[1] == 6 && waiting_of() == 0 && pk[8] == 1 && pk[9] == 1);
    t += 10000; fujibus_poll(&fb, t); assert(reply(&fb) == 0);  /* answered once */
    status(&fb); assert(reply(&fb) == 0);                       /* the client polls again: held again */
    fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 136);
    closeu(&fb); reply(&fb); assert(cancels == 0);
  }

  /* OPEN mid-stream: the old request is cancelled before the new one starts */
  cancels = 0; started = 0; fed = 0; open_get(&fb, "N1:HTTPS://example.com/one");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
  open_get(&fb, "N1:HTTPS://example.com/two"); assert(cancels == 1 && started == 2 && reply(&fb) == 0);
  assert(held(&fb) == 0 && fujibus_http_room(&fb) == FUJI_N_WINDOW);
  fujibus_http_body(&fb, (const uint8_t *)"two", 3); fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0); reply(&fb);
  status(&fb); m = reply(&fb); assert(waiting_of() == 3);
  readn(&fb, 3); m = reply(&fb); assert(!memcmp(pk + 6, "two", 3));
  closeu(&fb); reply(&fb);

  /* M: MOUNT mid-stream: the N: request is cancelled and its unit says 207; the mount starts */
  cancels = 0; started = 0; fed = 0; open_get(&fb, "N1:HTTPS://example.com/three");
  host_feed(&fb, ans, sizeof ans, FUJI_N_WINDOW); reply(&fb);
  { static const char mnt[] = "dc42\0\0https://example.com/d.dc42"; send_pkt(&fb, 0x6D, 'M', 0, 0, 0, mnt, sizeof mnt); }
  m = reply(&fb); assert(m == 7 && pk[6] == FUJI_MOUNT_STARTED && cancels == 1 && started == 2);
  assert(fujibus_http_room(&fb) >= FUJI_MEDIA_MAX); /* the image goes to the host as it comes */
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 207);
  closeu(&fb); reply(&fb);
  /* and an N: OPEN after it displaces the mount as before */
  mends = 0; open_get(&fb, "N1:HTTPS://example.com/four"); assert(mends == 1);
  fujibus_http_done(&fb, FUJI_ST_OK, (const uint8_t *)"4", 1); reply(&fb);
  closeu(&fb); reply(&fb);

  /* POST: an answer longer than the window streams too (its first STATUS answered once the window is full) */
  {
    static const uint8_t pm[2] = {13, 0}, m4[2] = {0, 4}, m0[2] = {0, 0};
    size_t got = 0; unsigned w;
    fed = 0; send_pkt(&fb, 0x71, 0x4F, 2, pm, 2, "N1:HTTPS://example.com/post", 28); reply(&fb);
    send_pkt(&fb, 0x71, 0x4D, 2, m4, 2, 0, 0); reply(&fb);
    send_pkt(&fb, 0x71, 0x57, 0, 0, 0, "a=b", 3); reply(&fb);
    send_pkt(&fb, 0x71, 0x4D, 2, m0, 2, 0, 0); reply(&fb);
    started = 0; status(&fb); assert(started == 1 && !strcmp(lastmethod, "POST") && reply(&fb) == 0);
    host_feed(&fb, ans, 100000, FUJI_N_WINDOW - 1); assert(reply(&fb) == 0);
    host_feed(&fb, ans, 100000, 1); m = reply(&fb); assert(m == 10 && waiting_of() == FUJI_N_WINDOW && pk[9] == 1);
    for (;;)
    {
      w = waiting_of();
      if (!w) break;
      while (w) { unsigned k = w > 256 ? 256 : w; readn(&fb, k); m = reply(&fb); assert(m == 6 + (int)k && !memcmp(pk + 6, ans + got, k)); got += k; w -= k; }
      host_feed(&fb, ans, 100000, 5000);
      if (fed == 100000) fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0);
      status(&fb); m = reply(&fb); assert(m == 10);
    }
    assert(got == 100000 && pk[9] == 136);
    closeu(&fb); reply(&fb);
  }

  /* a host that hands over more than the room it was given: the answer fails (207), nothing over the window kept */
  fed = 0; open_get(&fb, "N1:HTTPS://example.com/greedy");
  fujibus_http_body(&fb, ans, FUJI_N_WINDOW); reply(&fb);
  fujibus_http_body(&fb, ans, 1);
  assert(held(&fb) <= FUJI_N_WINDOW);
  fujibus_http_done(&fb, FUJI_ST_OK, NULL, 0);
  status(&fb); m = reply(&fb); assert(m == 10 && waiting_of() == 0 && pk[9] == 207);
  closeu(&fb); reply(&fb);

  fujibus_free(&fb);

  /* 16 December 2026: the card resumes a GET cut short (fuji_http.c); the responder sees only a pause in the body.
   * At Lisa Store's pace a full window lasts about 18 s, so a resume of a few seconds is not seen at all. */
  lastlog[0] = 0;
  assert(lisastore_pace(ans, 267776, 174000, 4000, 0) == 0);
  printf("Lisa Store's pace, a 4 s resume after 174,000 bytes: the whole answer, byte-exact, no early end\n");
  /* the log is quiet by default: no line per packet, STATUS or READ; the OPEN and the end are there */
  assert(!strstr(lastlog, "<- dev") && !strstr(lastlog, "STATUS ->") && strstr(lastlog, "OPEN ") &&
         strstr(lastlog, "HTTP done: status 1"));
  /* the risk that is left: a pause longer than the window lasts and the 3 s hold is Lisa Store's end */
  assert(lisastore_pace(ans, 267776, 174000, 25000, 0) == -1);
  printf("a 25 s pause (longer than the window lasts): STATUS says 0 waiting first, as before (the risk left)\n");
  /* verbose: every packet and STATUS is logged */
  lastlog[0] = 0;
  assert(lisastore_pace(ans, 40000, 40000, 0, 1) == 0);
  assert(strstr(lastlog, "<- dev 71 cmd 53") && strstr(lastlog, "STATUS -> "));

  printf("stream tests passed\n");
  return 0;
}
