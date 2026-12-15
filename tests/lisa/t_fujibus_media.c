/*
 * fujibus_media_test.c - tests for the M: (media) device in fujibus.c.
 * Build and run (no emulator needed):
 *   cc -Wall -Wextra -fsanitize=address,undefined -g -I src/lisa/io_board \
 *      src/lisa/io_board/tests/fujibus_media_test.c src/lisa/io_board/fujibus.c -o /tmp/fujibus_media_test \
 *      && /tmp/fujibus_media_test [real.dc42]
 *
 * SPDX-License-Identifier: GPL-2.0-only
 * Contributed by its author, Mike Wottle, from the LisaEm fuji-media fork.
 */
#include "fujibus.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

/* ---- fake host: records the streaming media calls ---- */
static int started, disk, ejects, eject_rc, end_rc;
static int begins, datas, ends, end_ok, begin_rc, data_rc;
static char lasturl[600], lastmethod[8], insname[80];
static uint32_t begin_total;
static size_t got_len;
static uint8_t got[FUJI_MEDIA_MAX + 4096];
static int hs(void *c, const char *m, const char *u, const uint8_t *b, size_t n)
{ (void)c; (void)b; (void)n; started++; snprintf(lasturl, sizeof lasturl, "%s", u); snprintf(lastmethod, 8, "%s", m); return 0; }
static void lg(void *c, const char *m) { (void)c; (void)m; }
static int dp(void *c) { (void)c; return disk; }
static int mbegin(void *c, const char *name, uint32_t total)
{ (void)c; begins++; begin_total = total; got_len = 0; snprintf(insname, sizeof insname, "%s", name); return begin_rc; }
static int mdata(void *c, const uint8_t *p, size_t n)
{ (void)c; datas++; if (data_rc) return data_rc; assert(got_len + n <= sizeof got); memcpy(got + got_len, p, n); got_len += n; return 0; }
static int mend(void *c, int ok)
{ (void)c; ends++; end_ok = ok; if (ok && !end_rc) disk = 1; return ok ? end_rc : 0; }
static int ej(void *c) { (void)c; ejects++; if (!eject_rc) disk = 0; return eject_rc; }
static const fujibus_host_t H = {hs, lg, dp, mbegin, mdata, mend, ej, 0};

/* ---- wire helpers (same framing as fujibus_test.c) ---- */
static void send_pkt(fujibus_t *fb, uint8_t dev, uint8_t cmd, const char *pl, int pln)
{
  uint8_t p[1100]; int n = 6, i;
  p[0] = dev; p[1] = cmd; p[4] = 0; p[5] = 0;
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
static int drain(fujibus_t *fb, uint8_t *out) { int n = 0, b; while ((b = fujibus_tx_pop(fb)) >= 0) out[n++] = b; return n; }
static int decode(const uint8_t *f, int n, uint8_t *pk)
{
  int m = 0, esc = 0, i; assert(n >= 2 && f[0] == 0xC0 && f[n - 1] == 0xC0);
  for (i = 1; i < n - 1; i++) { uint8_t b = f[i]; if (esc) { b = b == 0xDC ? 0xC0 : 0xDB; esc = 0; } else if (b == 0xDB) { esc = 1; continue; } pk[m++] = b; }
  return m;
}
/* send a command and return the reply packet; returns its length (0 = silence) */
static uint8_t pk[2000];
static int xfer(fujibus_t *fb, uint8_t cmd, const char *pl, int pln)
{
  static uint8_t f[4000]; int n;
  send_pkt(fb, 0x6D, cmd, pl, pln); n = drain(fb, f);
  return n ? decode(f, n, pk) : 0;
}
/* MOUNT payload: format NUL sha NUL url NUL */
static int mount(fujibus_t *fb, const char *fmt, const char *sha, const char *url)
{
  char b[900]; int n = snprintf(b, sizeof b, "%s%c%s%c%s%c", fmt, 0, sha, 0, url, 0);
  return xfer(fb, 'M', b, n);
}

/* ---- a valid Disk Copy 4.2 image ---- */
static uint8_t *make_dc42(size_t *len)
{
  size_t data = 819200, tags = 0, n = 84 + data + tags; uint8_t *d = calloc(1, n);
  d[0] = 4; memcpy(d + 1, "Test", 4);
  d[64] = data >> 24; d[65] = data >> 16; d[66] = data >> 8; d[67] = data;
  d[68] = tags >> 24; d[69] = tags >> 16; d[70] = tags >> 8; d[71] = tags;
  d[80] = 1; d[81] = 0x22; d[82] = 0x01; d[83] = 0x00;
  *len = n; return d;
}

static void state(fujibus_t *fb, int st, int err, int dsk)
{
  int m = xfer(fb, 'S', 0, 0);
  assert(m >= 6 + 8 && pk[0] == 0x6D && pk[1] == 0x06);
  if (pk[6] != st || pk[7] != err || pk[8] != dsk) { printf("state=%d err=%d disk=%d, wanted %d %d %d\n", pk[6], pk[7], pk[8], st, err, dsk); abort(); }
}
static int result(int m) { assert(m == 7 && pk[1] == 0x06); return pk[6]; }

static void reset_world(void)
{ started = ejects = eject_rc = end_rc = begins = datas = ends = end_ok = begin_rc = data_rc = 0; disk = 0; insname[0] = 0; got_len = 0; begin_total = 0; }

/* what a streaming host does: the body in pieces as it arrives, then the end of the request */
static void deliver(fujibus_t *fb, const uint8_t *p, size_t n, size_t piece)
{
  size_t off = 0;
  while (off < n) { size_t k = n - off < piece ? n - off : piece; fujibus_http_body(fb, p + off, k); off += k; }
  fujibus_http_done(fb, FUJI_ST_OK, NULL, 0);
}


int main(int argc, char **argv)
{
  fujibus_t fb; size_t len; uint8_t *img; int m;
  static const char *U = "https://raw.githubusercontent.com/GyroPilot/Apple-LisaFuji/main/LisaFuji.dc42";
  uint8_t sum[32]; char hex[65]; int i;

  /* sha256 known answer */
  fujibus_sha256((const uint8_t *)"abc", 3, sum);
  for (i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", sum[i]);
  assert(!strcmp(hex, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));

  fujibus_init(&fb, &H, 0); reset_world();
  img = make_dc42(&len);

  /* idle at start; STATUS carries no name */
  state(&fb, 0, 0, 0);

  /* happy path: MOUNT starts a GET, STATUS says downloading, completion inserts */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  assert(started == 1 && !strcmp(lastmethod, "GET") && !strcmp(lasturl, U));
  state(&fb, 1, 0, 0);
  deliver(&fb, img, len, 1000);
  assert(begins == 1 && begin_total == 819284 && len == 819284 && !strcmp(insname, "LisaFuji.dc42"));
  assert(datas >= 820 && got_len == len && !memcmp(got, img, len) && ends == 1 && end_ok == 1);
  state(&fb, 2, 0, 1);
  assert(pk[9] == 13 && !memcmp(pk + 14, "LisaFuji.dc42", 13)); /* name length, then size(4), then name */
  assert((pk[10] | pk[11] << 8 | pk[12] << 16 | (unsigned)pk[13] << 24) == len);

  /* MOUNT with a disk in the drive: "disk present", nothing fetched */
  started = 0;
  assert(result(mount(&fb, "dc42", "", U)) == 1 && started == 0);
  /* EJECT then MOUNT works */
  assert(result(xfer(&fb, 'E', 0, 0)) == 0 && ejects == 1);
  state(&fb, 0, 0, 0);
  assert(result(xfer(&fb, 'E', 0, 0)) == 1 && ejects == 1); /* nothing to eject */
  assert(result(mount(&fb, "dc42", "", U)) == 0 && started == 1);
  /* busy while downloading; EJECT refused too */
  assert(result(mount(&fb, "dc42", "", U)) == 2 && started == 1);
  assert(result(xfer(&fb, 'E', 0, 0)) == 2);
  /* download fails */
  fujibus_http_done(&fb, FUJI_ST_NOTFOUND, (const uint8_t *)"nope", 4);
  state(&fb, 3, 1, 0); assert(begins == 1 && ends == 1 && end_ok == 1); /* the 404 body was not given to the host */
  begins = ends = 0;
  /* an error after some data: the host is told to discard */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  fujibus_http_body(&fb, img, 5000); fujibus_http_body(&fb, img + 5000, 5000);
  assert(begins == 1 && ends == 0);
  fujibus_http_done(&fb, FUJI_ST_NOCONN, NULL, 0);
  state(&fb, 3, 1, 0); assert(ends == 1 && end_ok == 0 && got_len == 10000);
  begins = ends = 0;

  /* too large (> 1 MB) */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  { uint8_t *big = calloc(1, 84); memcpy(big, img, 84); big[64] = 0; big[65] = 0x1F; /* data 2 MB */
    deliver(&fb, big, 84, 1000); free(big); }
  state(&fb, 3, 2, 0); assert(begins == 0 && ends == 1 && end_ok == 0);
  ends = 0;
  /* not a Disk Copy image */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  datas = 0;
  { uint8_t *junk = calloc(1, 5000); memcpy(junk, "<html>hello</html>", 18);
    deliver(&fb, junk, 5000, 1000); free(junk); }
  state(&fb, 3, 3, 0); assert(begins == 0 && datas == 0 && ends == 1 && end_ok == 0);
  ends = 0;
  /* the header is judged across pieces: a short body that stops inside it */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  deliver(&fb, img, 50, 7);
  state(&fb, 3, 3, 0); assert(begins == 0 && ends == 1 && end_ok == 0);
  ends = 0;
  /* sizes in the header that do not add up */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  deliver(&fb, img, len - 1, 1000);
  state(&fb, 3, 3, 0); assert(begins == 1 && ends == 1 && end_ok == 0);
  begins = ends = 0;
  /* ... and one byte too many */
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  { uint8_t *more = malloc(len + 1); memcpy(more, img, len); more[len] = 0; deliver(&fb, more, len + 1, 1000); free(more); }
  state(&fb, 3, 3, 0); assert(ends == 1 && end_ok == 0);
  begins = ends = 0;
  /* sha256 mismatch, then match */
  fujibus_sha256(img, len, sum);
  for (i = 0; i < 32; i++) snprintf(hex + 2 * i, 3, "%02x", sum[i]);
  assert(result(mount(&fb, "dc42", "0000000000000000000000000000000000000000000000000000000000000000", U)) == 0);
  deliver(&fb, img, len, 1000);
  state(&fb, 3, 4, 0); assert(begins == 1 && ends == 1 && end_ok == 0);
  begins = ends = 0;
  assert(result(mount(&fb, "dc42", hex, U)) == 0);
  deliver(&fb, img, len, 1000);
  state(&fb, 2, 0, 1); assert(begins == 1 && ends == 1 && end_ok == 1);
  /* uppercase hex is accepted too */
  { char up[65]; for (i = 0; i < 65; i++) up[i] = (hex[i] >= 'a') ? hex[i] - 32 : hex[i];
    result(xfer(&fb, 'E', 0, 0));
    assert(result(mount(&fb, "dc42", up, U)) == 0);
    deliver(&fb, img, len, 1000); state(&fb, 2, 0, 1); }

  /* the SHA-256 runs over the pieces whatever their size (block boundaries at 63, 64, 65) */
  { static const size_t P[] = {1, 63, 64, 65, 4096, 700000, 900000}; unsigned k;
    for (k = 0; k < sizeof P / sizeof *P; k++)
    {
      result(xfer(&fb, 'E', 0, 0));
      assert(result(mount(&fb, "dc42", hex, U)) == 0);
      deliver(&fb, img, len, P[k]);
      state(&fb, 2, 0, 1);
    } }
  /* a disk appears while downloading: the insert fails and is reported */
  result(xfer(&fb, 'E', 0, 0));
  assert(result(mount(&fb, "dc42", "", U)) == 0);
  end_rc = FUJI_MERR_INSERT; deliver(&fb, img, len, 1000); end_rc = 0;
  state(&fb, 3, 5, 0);

  /* request validation: nothing is fetched */
  started = 0;
  assert(result(mount(&fb, "image", "", U)) == 4);                         /* format not supported yet */
  assert(result(mount(&fb, "dc42", "", "http://example.com/a.dc42")) == 3);   /* https only */
  assert(result(mount(&fb, "dc42", "", "ftp://example.com/a.dc42")) == 3);
  assert(result(mount(&fb, "dc42", "", "https://127.0.0.1/a.dc42")) == 3);    /* local */
  assert(result(mount(&fb, "dc42", "", "https://192.168.0.5/a.dc42")) == 3);  /* private */
  assert(result(mount(&fb, "dc42", "", "https://localhost/a.dc42")) == 3);
  assert(result(mount(&fb, "dc42", "", "https://user@example.com/a.dc42")) == 3);
  assert(result(mount(&fb, "dc42", "abc", U)) == 3);                       /* sha not 64 hex */
  assert(started == 0);
  m = xfer(&fb, 'M', "dc42", 4); assert(m == 6 && pk[1] == 0x15);          /* malformed payload: NAK */
  m = xfer(&fb, 'X', 0, 0); assert(m == 6 && pk[1] == 0x15);               /* unknown command */

  /* a file name from the URL is made safe */
  state(&fb, 3, 5, 0);
  assert(result(mount(&fb, "dc42", "", "https://example.com/a/b%20c/..%2f$x;rm.dc42?token=1#f")) == 0);
  deliver(&fb, img, len, 1000);
  { const char *c; for (c = insname; *c; c++) assert((*c >= '0' && *c <= '9') || (*c >= 'A' && *c <= 'Z') || (*c >= 'a' && *c <= 'z') || *c == '.' || *c == '_' || *c == '-');
    assert(strlen(insname) > 4 && strlen(insname) < 64 && insname[0] != '.'); }
  result(xfer(&fb, 'E', 0, 0));

  /* an N: request while downloading interrupts the download (the host drops it) */
  assert(result(mount(&fb, "dc42", "", U)) == 0); begins = ends = 0;
  fujibus_http_body(&fb, img, 3000); assert(begins == 1);
  { uint8_t par[2] = {4, 0}; char o[40]; int n = 0; memcpy(o, "N1:HTTPS://example.com/x", 25); n = 25;
    { uint8_t p[1100]; int k = 8 + n; p[0] = 0x71; p[1] = 0x4F; p[5] = 2; p[6] = par[0]; p[7] = par[1]; memcpy(p + 8, o, n); p[2] = k & 255; p[3] = k >> 8; p[4] = 0; p[4] = fujibus_checksum(p, k);
      fujibus_rx_byte(&fb, 0xC0); for (i = 0; i < k; i++) fujibus_rx_byte(&fb, p[i]); fujibus_rx_byte(&fb, 0xC0); } }
  { uint8_t f[100]; drain(&fb, f); }
  fujibus_http_done(&fb, FUJI_ST_OK, (const uint8_t *)"x", 1); /* the N: answer, not the image */
  { uint8_t f[100]; drain(&fb, f); }
  assert(ends == 1 && end_ok == 0);
  state(&fb, 3, 6, 0);
  /* a refusal by the host at the start, and a data failure */
  result(xfer(&fb, 'E', 0, 0)); reset_world();
  assert(result(mount(&fb, "dc42", "", U)) == 0); begin_rc = 1;
  deliver(&fb, img, len, 1000); begin_rc = 0;
  state(&fb, 3, 5, 0); assert(begins == 1 && datas == 0 && ends == 1 && end_ok == 0);
  assert(result(mount(&fb, "dc42", "", U)) == 0); data_rc = 1; ends = 0;
  deliver(&fb, img, len, 1000); data_rc = 0;
  state(&fb, 3, 5, 0); assert(ends == 1 && end_ok == 0);

  /* host without media support: result 5 */
  { static const fujibus_host_t H0 = {hs, lg, 0, 0, 0, 0, 0, 0}; fujibus_t f0; fujibus_init(&f0, &H0, 0);
    assert(result(mount(&f0, "dc42", "", U)) == 5); fujibus_free(&f0); }

  /* a real image, if one was given */
  if (argc > 1)
  {
    FILE *f = fopen(argv[1], "rb"); uint8_t *r = malloc(1 << 20); size_t rn;
    assert(f); rn = fread(r, 1, 1 << 20, f); fclose(f);
    reset_world(); fujibus_init(&fb, &H, 0);
    assert(result(mount(&fb, "dc42", "", U)) == 0);
    deliver(&fb, r, rn, 1000);
    state(&fb, 2, 0, 1); printf("real image %s (%zu bytes): accepted\n", argv[1], rn); free(r);
  }

  free(img); fujibus_free(&fb);
  printf("media tests passed\n");
  return 0;
}
