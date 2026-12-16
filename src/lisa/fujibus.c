/*
 * fujibus.c - FujiBus protocol responder for a serial FujiNet.  See fujibus.h.
 *
 * Behaviour (including the odd corners, such as staying silent on malformed packets and
 * NAKing CLOSE after a failed fetch) follows Tim O'Connor's PCFuji.py, which in turn
 * follows RS-232 FujiNet firmware 1.6.
 *
 * SPDX-License-Identifier: GPL-2.0-only
 * Contributed by its author, Mike Wottle, from the LisaEm fuji-media fork.
 */
#include "fujibus.h"

#include <stdarg.h>
#include <string.h>

/* Riptide (Lisa card), 15 December 2026: the same file is the card's ARM program, which is built
 * -ffreestanding with Riptide's small C library (src/amiga/libc.c), and that has no ctype, strings.h,
 * stdio, stdlib or time.  The few pieces used here are below (fb_...), and used in both builds so
 * that the host tests run them.  The card's memory is its pool (rt_malloc). */
#if __STDC_HOSTED__
#include <strings.h>
#include <stdlib.h>
#include <time.h>
#ifdef __MSVCRT__
#define localtime_r(t, r) (*(r) = *localtime(t), (r))
#endif
#define FB_MALLOC malloc
#define FB_FREE free
#define FB_REALLOC(p, old, n) realloc(p, n)
#else
#define FB_FREESTANDING 1
void *rt_malloc(size_t n);
void rt_free(void *p);
#define FB_MALLOC rt_malloc
#define FB_FREE rt_free
#endif
#if defined(__MSVCRT__) || defined(FB_FREESTANDING)
#define FB_NO_INET 1 /* no inet_aton / inet_pton: strict dotted decimal only, no IPv6 literals */
#endif

static int fb_isdigit(int c) { return c >= '0' && c <= '9'; }
static int fb_isxdigit(int c) { return fb_isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
static int fb_isalnum(int c) { return fb_isdigit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }
static int fb_lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
static int fb_strncasecmp(const char *a, const char *b, size_t n)
{
  for (; n; n--, a++, b++)
  {
    int d = fb_lower((unsigned char)*a) - fb_lower((unsigned char)*b);
    if (d || !*a)
      return d;
  }
  return 0;
}
static int fb_strcasecmp(const char *a, const char *b)
{
  for (;; a++, b++)
  {
    int d = fb_lower((unsigned char)*a) - fb_lower((unsigned char)*b);
    if (d || !*a)
      return d;
  }
}
static size_t fb_strcspn(const char *s, const char *reject)
{
  size_t n = 0;
  for (; s[n]; n++)
    if (strchr(reject, s[n]))
      break;
  return n;
}
static size_t fb_strnlen(const char *s, size_t max)
{
  size_t n = 0;
  while (n < max && s[n])
    n++;
  return n;
}
static void *fb_memchr(const void *p, int c, size_t n)
{
  const uint8_t *q = (const uint8_t *)p;
  for (; n; n--, q++)
    if (*q == (uint8_t)c)
      return (void *)q;
  return NULL;
}
static int fb_atoi(const char *s)
{
  int v = 0;
  while (fb_isdigit((unsigned char)*s))
    v = v * 10 + (*s++ - '0');
  return v;
}
#define isdigit fb_isdigit
#define isxdigit fb_isxdigit
#define isalnum fb_isalnum
#define strncasecmp fb_strncasecmp
#define strcasecmp fb_strcasecmp
#define strcspn fb_strcspn
#define strnlen fb_strnlen
#define memchr fb_memchr
#define atoi fb_atoi

/* A small vsnprintf: %s, %d, %u, %x, %X and %%, with a width and a 0 flag; no more is used here. */
static void fb_vsnprintf(char *buf, size_t sz, const char *fmt, va_list ap)
{
  size_t n = 0;
#define PUT(ch) do { if (n + 1 < sz) buf[n] = (char)(ch); n++; } while (0)
  for (; *fmt; fmt++)
  {
    char tmp[12];
    int width = 0, zero = 0, len = 0, neg = 0;
    unsigned v = 0, base = 10;
    const char *str;
    if (*fmt != '%')
    {
      PUT(*fmt);
      continue;
    }
    fmt++;
    if (*fmt == '0')
      zero = 1, fmt++;
    while (fb_isdigit((unsigned char)*fmt))
      width = width * 10 + (*fmt++ - '0');
    switch (*fmt)
    {
    case 's':
      str = va_arg(ap, const char *);
      if (!str)
        str = "(null)";
      while (*str)
        PUT(*str++);
      continue;
    case 'd':
    {
      int i = va_arg(ap, int);
      neg = i < 0;
      v = neg ? 0u - (unsigned)i : (unsigned)i;
      break;
    }
    case 'u':
      v = va_arg(ap, unsigned);
      break;
    case 'x':
    case 'X':
      v = va_arg(ap, unsigned);
      base = 16;
      break;
    default:
      PUT('%');
      if (*fmt)
        PUT(*fmt);
      else
        fmt--;
      continue;
    }
    do
    {
      unsigned dgt = v % base;
      tmp[len++] = (char)(dgt < 10 ? '0' + dgt : (*fmt == 'X' ? 'A' : 'a') + dgt - 10);
      v /= base;
    } while (v);
    if (neg)
      PUT('-');
    for (; width > len + neg; width--)
      PUT(zero ? '0' : ' ');
    while (len)
      PUT(tmp[--len]);
  }
  if (sz)
    buf[n < sz ? n : sz - 1] = 0;
#undef PUT
}
static void fb_snprintf(char *buf, size_t sz, const char *fmt, ...)
{
  va_list ap;
  va_start(ap, fmt);
  fb_vsnprintf(buf, sz, fmt, ap);
  va_end(ap);
}

#ifndef FB_REALLOC
static void *fb_realloc(void *p, size_t old, size_t n)
{
  void *q = FB_MALLOC(n);
  if (q && p)
    memcpy(q, p, old < n ? old : n);
  if (q)
    FB_FREE(p);
  return q;
}
#define FB_REALLOC(p, old, n) fb_realloc(p, old, n)
#endif

#define END 0xC0
#define ESC 0xDB
#define ESC_END 0xDC
#define ESC_ESC 0xDD
#define ACK 0x06
#define NAK 0x15

static const int FIELD_BYTES[8] = {0, 1, 2, 3, 4, 2, 4, 4};

static void flog(fujibus_t *fb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void flog(fujibus_t *fb, const char *fmt, ...)
{
  char buf[256];
  va_list ap;
  if (!fb->host || !fb->host->log)
    return;
  va_start(ap, fmt);
  fb_vsnprintf(buf, sizeof buf, fmt, ap);
  va_end(ap);
  fb->host->log(fb->ctx, buf);
}
/* a line for every packet, STATUS or poll only when the host asks for them (fb->verbose, 18 December 2026): on the
 * Pi the card's log is the kernel's 64 KiB ring, and a download's packets pushed everything else out of it */
#define VLOG(fb, ...) \
  do \
  { \
    if ((fb)->verbose) \
      flog(fb, __VA_ARGS__); \
  } while (0)

uint8_t fujibus_checksum(const uint8_t *buf, size_t n)
{
  unsigned c = 0;
  size_t i;
  for (i = 0; i < n; i++)
  {
    c += buf[i];
    c = (c >> 8) + (c & 0xFF);
  }
  return (uint8_t)(c & 0xFF);
}

/* ---- transmit queue ------------------------------------------------------ */

static void txq_put(fujibus_t *fb, uint8_t b)
{
  if (fb->tx_count >= FUJIBUS_TXQ_SIZE)
    return; /* the Lisa isn't reading; drop rather than grow */
  fb->tx[(fb->tx_head + fb->tx_count) % FUJIBUS_TXQ_SIZE] = b;
  fb->tx_count++;
}

int fujibus_tx_pop(fujibus_t *fb)
{
  int b;
  if (!fb->tx_count)
    return -1;
  b = fb->tx[fb->tx_head];
  fb->tx_head = (fb->tx_head + 1) % FUJIBUS_TXQ_SIZE;
  fb->tx_count--;
  return b;
}

static void send_reply(fujibus_t *fb, uint8_t dev, uint8_t cmd, const uint8_t *payload, size_t plen)
{
  uint8_t hdr[6];
  size_t n = 6 + plen, i;
  uint8_t sum;
  unsigned c;

  hdr[0] = dev;
  hdr[1] = cmd;
  hdr[2] = n & 0xFF;
  hdr[3] = (n >> 8) & 0xFF;
  hdr[4] = 0;
  hdr[5] = 0;
  /* checksum over header (checksum byte 0) + payload */
  c = 0;
  for (i = 0; i < 6; i++)
  {
    c += hdr[i];
    c = (c >> 8) + (c & 0xFF);
  }
  for (i = 0; i < plen; i++)
  {
    c += payload[i];
    c = (c >> 8) + (c & 0xFF);
  }
  sum = (uint8_t)(c & 0xFF);
  hdr[4] = sum;

  txq_put(fb, END);
  for (i = 0; i < 6 + plen; i++)
  {
    uint8_t b = (i < 6) ? hdr[i] : payload[i - 6];
    if (b == END)
    {
      txq_put(fb, ESC);
      txq_put(fb, ESC_END);
    }
    else if (b == ESC)
    {
      txq_put(fb, ESC);
      txq_put(fb, ESC_ESC);
    }
    else
      txq_put(fb, b);
  }
  txq_put(fb, END);
}

/* ---- helpers ------------------------------------------------------------- */

/* The N: answer's window is emptied (and given back). */
static void win_clear(fujibus_t *fb)
{
  FB_FREE(fb->data);
  fb->data = NULL;
  fb->data_len = fb->pos = fb->data_cap = 0;
}

/* An N: answer still coming is stopped: the host cancels its request (no more pieces come for it). */
static void n_cancel(fujibus_t *fb)
{
  if (!fb->n_busy)
    return;
  fb->n_busy = 0;
  fb->waiting = 0;
  fb->deferred_kind = 0;
  fb->status_held = 0;
  if (fb->host && fb->host->http_cancel)
    fb->host->http_cancel(fb->ctx);
}

/* n more bytes of the answer into the window: 0, or -1 if they do not fit (or no memory) */
static int win_put(fujibus_t *fb, const uint8_t *p, size_t n)
{
  size_t have = fb->data_len - fb->pos;
  if (n > FUJI_N_WINDOW - have)
    return -1;
  if (fb->data_len + n > fb->data_cap)
  {
    if (fb->pos) /* the bytes already read make room */
    {
      memmove(fb->data, fb->data + fb->pos, have);
      fb->data_len = have;
      fb->pos = 0;
    }
    if (fb->data_len + n > fb->data_cap)
    {
      size_t cap = fb->data_cap ? fb->data_cap : 4096;
      uint8_t *np;
      while (cap < fb->data_len + n)
        cap *= 2;
      if (cap > FUJI_N_WINDOW)
        cap = FUJI_N_WINDOW;
      np = (uint8_t *)FB_REALLOC(fb->data, fb->data_len, cap);
      if (!np)
        return -1;
      fb->data = np;
      fb->data_cap = cap;
    }
  }
  memcpy(fb->data + fb->data_len, p, n);
  fb->data_len += n;
  return 0;
}

static void reset_unit(fujibus_t *fb)
{
  n_cancel(fb);
  win_clear(fb);
  FB_FREE(fb->post);
  fb->post = NULL;
  fb->post_len = 0;
  fb->acc_bad = fb->post_bad = 0;
  fb->is_open = fb->failed = fb->waiting = 0;
  fb->status = 0;
  fb->chan = 0;
  fb->pending_txn = 0;
  fb->deferred_kind = 0;
  strcpy(fb->method, "GET");
  fb->spec[0] = 0;
}

/* "N1:HTTPS://host/path" -> pointer to "HTTPS://host/path" */
static const char *strip_unit(const char *spec)
{
  while (*spec == ' ')
    spec++;
  if ((spec[0] == 'N' || spec[0] == 'n') && (isdigit((unsigned char)spec[1]) && spec[2] == ':'))
    return spec + 3;
  if ((spec[0] == 'N' || spec[0] == 'n') && spec[1] == ':')
    return spec + 2;
  return spec;
}


/* ---- what the Lisa may ask the host to fetch ------------------------------ */

/* The Lisa (or a disk image it boots) can name any URL.  Without a check, that makes the
 * host fetch things only the host can reach: localhost services, LAN devices, cloud
 * metadata addresses.  So, unless LISAEM_FUJINET_ALLOW_LOCAL=1, we refuse:
 *   - URLs with userinfo, backslashes, spaces/control characters, or a host that is not
 *     plain letters/digits/dots/hyphens (so '%', '@', '\' tricks can't make our idea of
 *     the host differ from the HTTP backend's);
 *   - "localhost";
 *   - any host the system's own parser (inet_aton / inet_pton) reads as an address that
 *     is not public: that covers the decimal, hex, octal and short IPv4 forms a resolver
 *     accepts.  IPv6 literals are allowed only inside global unicast 2000::/3 (minus
 *     6to4 and Teredo, which embed IPv4 addresses);
 *   - numeric-looking hosts the system parser rejects (a backend might accept them).
 * Limits: a hostname that merely RESOLVES to a private address, and redirects to one,
 * are not caught here (Riptide's card: its HTTP client, fuji_http.c, checks each resolved
 * address with fujibus_addr_is_local() and each redirect's host with this). */

#ifndef FB_NO_INET
#include <arpa/inet.h>
#include <netinet/in.h>
#endif

static int v4_blocked(uint32_t a) /* host byte order */
{
  unsigned o0 = a >> 24, o1 = (a >> 16) & 255;
  return o0 == 0 || o0 == 10 || o0 == 127 || o0 >= 224 || (o0 == 100 && o1 >= 64 && o1 <= 127) ||
         (o0 == 169 && o1 == 254) || (o0 == 172 && o1 >= 16 && o1 <= 31) || (o0 == 192 && o1 == 168) ||
         (o0 == 192 && o1 == 0 && ((a >> 8) & 255) == 0) /* 192.0.0.0/24 */ ||
         (o0 == 198 && (o1 == 18 || o1 == 19)) /* benchmarking */;
}

/* Riptide (Lisa card), 15 December 2026: the address rule on its own, so that the card's HTTP client
 * (fuji_http.c) checks every address a name resolves to, and every redirect's, by the same rule. */
int fujibus_addr_is_local(const uint8_t *a, size_t len)
{
  if (len == 4)
    return v4_blocked((uint32_t)a[0] << 24 | (uint32_t)a[1] << 16 | (uint32_t)a[2] << 8 | a[3]);
  if (len != 16)
    return 1;
  /* only global unicast 2000::/3, and not 6to4 (2002::/16) or Teredo (2001:0::/32) */
  if ((a[0] & 0xE0) != 0x20)
    return 1;
  if (a[0] == 0x20 && a[1] == 0x02)
    return 1;
  if (a[0] == 0x20 && a[1] == 0x01 && a[2] == 0 && a[3] == 0)
    return 1;
  return 0;
}

#ifdef FB_NO_INET
/* No inet_aton here: accept only strict dotted decimal (no leading zeros), refuse the rest. */
static int strict_dotted(const char *h, uint32_t *out)
{
  uint32_t a = 0;
  int n;
  const char *p = h;
  for (n = 0; n < 4; n++)
  {
    long v = 0;
    int digits = 0;
    if (!isdigit((unsigned char)*p))
      return 0;
    if (*p == '0' && isdigit((unsigned char)p[1]))
      return 0;
    while (isdigit((unsigned char)*p) && digits < 4)
    {
      v = v * 10 + (*p++ - '0');
      digits++;
    }
    if (v > 255)
      return 0;
    a = (a << 8) | (uint32_t)v;
    if (n < 3 && *p++ != '.')
      return 0;
  }
  *out = a;
  return *p == 0;
}
#endif

int fujibus_host_is_local(const char *authority)
{
  char h[256];
  size_t n, i;
  const char *port;

  if (authority[0] == '[') /* IPv6 literal */
  {
#ifdef FB_NO_INET
    return 1; /* no inet_pton in the portable core: refuse IPv6 literals on Windows and on the card */
#else
    const char *close = strchr(authority, ']');
    struct in6_addr a6;
    if (!close || (size_t)(close - authority - 1) >= sizeof h || close == authority + 1)
      return 1;
    memcpy(h, authority + 1, (size_t)(close - authority - 1));
    h[close - authority - 1] = 0;
    if (close[1] != 0 && close[1] != ':')
      return 1;
    for (port = close + 1; *port; port++)
      if (port != close + 1 && !isdigit((unsigned char)*port))
        return 1;
    if (inet_pton(AF_INET6, h, &a6) != 1)
      return 1;
    return fujibus_addr_is_local(a6.s6_addr, 16);
#endif
  }

  n = strcspn(authority, ":");
  if (n == 0 || n >= sizeof h)
    return 1;
  memcpy(h, authority, n);
  h[n] = 0;
  port = authority + n;
  if (*port == ':')
    for (port++; *port; port++)
      if (!isdigit((unsigned char)*port))
        return 1; /* also rejects '@' (userinfo) and anything else odd after the host */
  /* host: letters, digits, dots, hyphens only (no '%', '\', '@', spaces, ...) */
  for (i = 0; i < n; i++)
    if (!isalnum((unsigned char)h[i]) && h[i] != '.' && h[i] != '-')
      return 1;
  while (n && h[n - 1] == '.') /* "localhost." */
    h[--n] = 0;
  if (!n)
    return 1;

  if (!strcasecmp(h, "localhost") || (n > 10 && !strcasecmp(h + n - 10, ".localhost")))
    return 1;

  {
    uint32_t a;
#ifndef FB_NO_INET
    struct in_addr ia;
    if (inet_aton(h, &ia)) /* the same forms the resolver turns into an address */
      return v4_blocked(ntohl(ia.s_addr));
#else
    if (strict_dotted(h, &a))
      return v4_blocked(a);
#endif
    (void)a;
  }
  /* Not an address the system parser takes, but a backend might: refuse anything that
   * looks numeric (only digits, dots and hex/0x letters with a leading digit). */
  if (isdigit((unsigned char)h[0]))
  {
    int allnum = 1;
    for (i = 0; i < n; i++)
      if (!isxdigit((unsigned char)h[i]) && h[i] != '.' && h[i] != 'x' && h[i] != 'X')
        allnum = 0;
    if (allnum)
      return 1;
  }
  return 0;
}

/* Parse scheme://host[:port]/path.  Returns 1 if http/https. */
static int parse_url(const char *url, char *host, size_t hostsz, const char **path)
{
  const char *p;
  size_t n;
  if (strncasecmp(url, "http://", 7) == 0)
    p = url + 7;
  else if (strncasecmp(url, "https://", 8) == 0)
    p = url + 8;
  else
    return 0;
  {
    const unsigned char *c;
    for (c = (const unsigned char *)url; *c; c++)
      if (*c <= 0x20 || *c == 0x7F || *c == '\\')
        return 0; /* spaces, control characters and backslashes: refuse, backends disagree on them */
  }
  n = strcspn(p, "/?#");
  if (n >= hostsz)
    return 0;
  memcpy(host, p, n);
  host[n] = 0;
  *path = p[n] ? p + n : "/";
  return 1;
}

static void adapter_config(uint8_t cfg[140])
{
  memset(cfg, 0, 140);
  memcpy(cfg + 0, "LISAEM-FUJINET", 14);
  memcpy(cfg + 33, "lisaem-host", 11);
  /* the host is this machine: loopback, so the Lisa's own web-page posts to /config
   * (the Speed menu) come back to us */
  cfg[97] = 127; cfg[98] = 0; cfg[99] = 0; cfg[100] = 1;       /* address */
  cfg[101] = 127; cfg[102] = 0; cfg[103] = 0; cfg[104] = 1;    /* gateway */
  cfg[105] = 255; cfg[106] = 255; cfg[107] = 255; cfg[108] = 0; /* netmask */
  cfg[109] = 127; cfg[110] = 0; cfg[111] = 0; cfg[112] = 1;    /* dns */
  memcpy(cfg + 125, "LisaEm FujiBus", 14);
}

/* Handle the form the Lisa posts to the FujiNet's own /config page (Speed menu). */
static void web_config(fujibus_t *fb)
{
  const char *body = fb->post ? (const char *)fb->post : "";
  size_t n = fb->post_len;
  char tmp[256];
  const char *p;
  if (n >= sizeof tmp)
    n = sizeof tmp - 1;
  memcpy(tmp, body, n);
  tmp[n] = 0;
  p = strstr(tmp, "serial_baud=");
  if (p)
  {
    fb->baud = atoi(p + 12);
    flog(fb, "web /config: serial_baud=%d noted (emulated line speed is not changed)", fb->baud);
  }
  if (strstr(tmp, "resetfuji="))
    flog(fb, "web /config: reset FujiNet (nothing to do in the emulator)");
}

/* Start the HTTP request for the current spec.  Returns 1 if started (reply deferred). */

/* ---- SHA-256 (FIPS 180-4) -------------------------------------------------- */

static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

#define ROR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(uint32_t s[8], const uint8_t *p)
{
  uint32_t w[64], a, b, c, d, e, f, g, h, t1, t2;
  int i;
  for (i = 0; i < 16; i++)
    w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) | ((uint32_t)p[4 * i + 2] << 8) | p[4 * i + 3];
  for (i = 16; i < 64; i++)
  {
    uint32_t s0 = ROR(w[i - 15], 7) ^ ROR(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = ROR(w[i - 2], 17) ^ ROR(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  a = s[0]; b = s[1]; c = s[2]; d = s[3]; e = s[4]; f = s[5]; g = s[6]; h = s[7];
  for (i = 0; i < 64; i++)
  {
    t1 = h + (ROR(e, 6) ^ ROR(e, 11) ^ ROR(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
    t2 = (ROR(a, 2) ^ ROR(a, 13) ^ ROR(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
    h = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
  }
  s[0] += a; s[1] += b; s[2] += c; s[3] += d; s[4] += e; s[5] += f; s[6] += g; s[7] += h;
}

static const uint32_t SHA_INIT[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};

/* Incremental: s the state, blk/blk_len the part block waiting, total the bytes so far. */
static void sha_update(uint32_t s[8], uint8_t blk[64], size_t *blk_len, const uint8_t *p, size_t n)
{
  if (*blk_len)
  {
    size_t k = 64 - *blk_len < n ? 64 - *blk_len : n;
    memcpy(blk + *blk_len, p, k);
    *blk_len += k;
    p += k;
    n -= k;
    if (*blk_len < 64)
      return;
    sha256_block(s, blk);
    *blk_len = 0;
  }
  for (; n >= 64; p += 64, n -= 64)
    sha256_block(s, p);
  memcpy(blk, p, n);
  *blk_len = n;
}

static void sha_final(uint32_t s[8], uint8_t blk[64], size_t blk_len, uint64_t total, uint8_t out[32])
{
  uint8_t tail[128];
  size_t i, tl, rem = blk_len;
  uint64_t bits = total * 8;
  memset(tail, 0, sizeof tail);
  memcpy(tail, blk, rem);
  tail[rem] = 0x80;
  tl = (rem < 56) ? 64 : 128;
  for (i = 0; i < 8; i++)
    tail[tl - 1 - i] = (uint8_t)(bits >> (8 * i));
  sha256_block(s, tail);
  if (tl == 128)
    sha256_block(s, tail + 64);
  for (i = 0; i < 8; i++)
  {
    out[4 * i] = (uint8_t)(s[i] >> 24);
    out[4 * i + 1] = (uint8_t)(s[i] >> 16);
    out[4 * i + 2] = (uint8_t)(s[i] >> 8);
    out[4 * i + 3] = (uint8_t)s[i];
  }
}

void fujibus_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
  uint32_t s[8];
  uint8_t blk[64];
  size_t bl = 0;
  memcpy(s, SHA_INIT, sizeof s);
  sha_update(s, blk, &bl, data, len);
  sha_final(s, blk, bl, len, out);
}

/* ---- M: media device ------------------------------------------------------- */

static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }

/* Disk Copy 4.2: 84-byte header (name length at 0, data size at 64, tag size at 68, magic
 * 0x0100 at 82), then the data, then the tags.  Returns 0 and the image's whole size, or the
 * FUJI_MERR_* code of what is wrong with the header (the 84 bytes are all that is looked at here;
 * the whole image's size is checked as the body ends). */
static int dc42_header(const uint8_t *d, uint32_t *total)
{
  uint32_t data, tags;
  if (d[0] > 63 || d[82] != 0x01 || d[83] != 0x00)
    return FUJI_MERR_NOT_DC42;
  data = be32(d + 64);
  tags = be32(d + 68);
  if (data < 512)
    return FUJI_MERR_NOT_DC42;
  if (data > FUJI_MEDIA_MAX || tags > FUJI_MEDIA_MAX || (uint64_t)84 + data + tags > FUJI_MEDIA_MAX)
    return FUJI_MERR_TOO_BIG;
  *total = 84 + data + tags;
  return 0;
}

/* A safe cache file name from the last path segment of the URL. */
static void media_file_name(const char *url, char *out, size_t outsz)
{
  const char *p = strstr(url, "://"), *seg, *e;
  size_t n = 0, i;
  p = p ? p + 3 : url;
  p += strcspn(p, "/?#"); /* skip the host */
  seg = p;
  e = p + strcspn(p, "?#");
  while (p < e)
  {
    if (*p == '/')
      seg = p + 1;
    p++;
  }
  for (i = 0; seg + i < e && n < outsz - 8 && n < 48; i++)
  {
    unsigned char c = (unsigned char)seg[i];
    out[n++] = (isalnum(c) || c == '.' || c == '_' || c == '-') ? (char)c : '_';
  }
  out[n] = 0;
  while (out[0] == '.') /* no hidden or dot-dot names */
    memmove(out, out + 1, strlen(out));
  if (!out[0])
    strcpy(out, "disk");
  n = strlen(out);
  if (n < 5 || strcasecmp(out + n - 5, ".dc42") != 0)
    strcat(out, ".dc42");
}

static void media_fail(fujibus_t *fb, int err)
{
  fb->media_busy = 0;
  fb->media_state = FUJI_MEDIA_ERROR;
  fb->media_err = err;
}

/* End the download with a failure: the host discards whatever it has (if any body bytes came). */
static void media_abort(fujibus_t *fb, int err)
{
  if (fb->media_busy) /* always: the host also cancels the transfer, whatever came of it so far */
    fb->host->media_end(fb->ctx, 0);
  media_fail(fb, err); /* also ends our claim on the HTTP slot: later pieces are ignored */
}

/* A piece of the M: download's body. */
static void media_body(fujibus_t *fb, const uint8_t *p, size_t n)
{
  while (n && fb->media_busy)
  {
    size_t k = n;
    if (fb->media_got < sizeof fb->media_hdr) /* gather the header */
    {
      size_t room = sizeof fb->media_hdr - fb->media_got;
      if (k > room)
        k = room;
      memcpy(fb->media_hdr + fb->media_got, p, k);
      fb->media_got += k;
      p += k;
      n -= k;
      if (fb->media_got < sizeof fb->media_hdr)
        return;
      {
        int err = dc42_header(fb->media_hdr, &fb->media_total);
        if (err)
          return media_abort(fb, err);
      }
      if (!fb->host->media_begin || fb->host->media_begin(fb->ctx, fb->media_name, fb->media_total) != 0)
        return media_abort(fb, FUJI_MERR_INSERT);
      fb->media_began = 1;
      /* the header goes to the host first, then whatever came after it */
      if (fb->host->media_data(fb->ctx, fb->media_hdr, sizeof fb->media_hdr) != 0)
        return media_abort(fb, FUJI_MERR_INSERT);
      sha_update(fb->media_h, fb->media_blk, &fb->media_blk_len, fb->media_hdr, sizeof fb->media_hdr);
      continue;
    }
    if (fb->media_got + k > fb->media_total) /* more than the header said */
      return media_abort(fb, FUJI_MERR_NOT_DC42);
    if (fb->host->media_data(fb->ctx, p, k) != 0)
      return media_abort(fb, FUJI_MERR_INSERT);
    sha_update(fb->media_h, fb->media_blk, &fb->media_blk_len, p, k);
    fb->media_got += k;
    p += k;
    n -= k;
  }
}

/* The M: download's request is over. */
static void media_done(fujibus_t *fb, int status)
{
  uint8_t sum[32];
  int rc;
  if (status != FUJI_ST_OK)
    return media_abort(fb, FUJI_MERR_DOWNLOAD);
  if (fb->media_got < sizeof fb->media_hdr || fb->media_got != fb->media_total)
    return media_abort(fb, FUJI_MERR_NOT_DC42); /* nothing, or less than the header promised */
  if (fb->media_sha[0])
  {
    char hex[65];
    int i;
    static const char DIG[] = "0123456789abcdef";
    sha_final(fb->media_h, fb->media_blk, fb->media_blk_len, fb->media_got, sum);
    for (i = 0; i < 32; i++)
    {
      hex[2 * i] = DIG[sum[i] >> 4];
      hex[2 * i + 1] = DIG[sum[i] & 15];
    }
    hex[64] = 0;
    if (strcasecmp(hex, fb->media_sha) != 0)
      return media_abort(fb, FUJI_MERR_SHA256);
  }
  rc = fb->host->media_end(fb->ctx, 1);
  if (rc != 0)
    return media_fail(fb, rc);
  fb->media_busy = 0;
  fb->media_state = FUJI_MEDIA_MOUNTED;
  fb->media_err = FUJI_MERR_NONE;
  fb->media_size = fb->media_got;
  flog(fb, "M: mounted %s (%u bytes)", fb->media_name, (unsigned)fb->media_got);
}

static void media_reply(fujibus_t *fb, uint8_t result)
{
  send_reply(fb, FUJIBUS_DEV_MEDIA, ACK, &result, 1);
}

static int disk_in(fujibus_t *fb)
{
  return fb->host && fb->host->media_disk_present && fb->host->media_disk_present(fb->ctx) ? 1 : 0;
}

static void media_mount(fujibus_t *fb, const uint8_t *pl, size_t plen)
{
  const char *fmt = (const char *)pl, *sha, *url, *end = (const char *)pl + plen;
  const char *z1, *z2, *z3, *path;
  char host[256];
  size_t i;

  z1 = memchr(fmt, 0, plen);
  z2 = z1 ? memchr(z1 + 1, 0, end - (z1 + 1)) : NULL;
  z3 = z2 ? memchr(z2 + 1, 0, end - (z2 + 1)) : NULL;
  if (!z3)
  {
    flog(fb, "M: MOUNT payload is not three strings -> NAK");
    send_reply(fb, FUJIBUS_DEV_MEDIA, NAK, NULL, 0);
    return;
  }
  sha = z1 + 1;
  url = z2 + 1;

  if (!fb->host || !fb->host->media_begin || !fb->host->media_data || !fb->host->media_end || !fb->host->media_disk_present || !fb->host->http_start)
    return media_reply(fb, FUJI_MOUNT_UNSUPPORTED);
  if (strcasecmp(fmt, "dc42") != 0)
    return media_reply(fb, FUJI_MOUNT_BAD_FORMAT);
  if (sha[0] && strlen(sha) != 64)
    return media_reply(fb, FUJI_MOUNT_BAD_REQUEST);
  for (i = 0; sha[i]; i++)
    if (!isxdigit((unsigned char)sha[i]))
      return media_reply(fb, FUJI_MOUNT_BAD_REQUEST);
  if (strncasecmp(url, "https://", 8) != 0 || strlen(url) > 255 || !parse_url(url, host, sizeof host, &path) ||
      (!fb->allow_local && fujibus_host_is_local(host)))
  {
    flog(fb, "M: refusing url (https only, no local or private addresses)");
    return media_reply(fb, FUJI_MOUNT_BAD_REQUEST);
  }
  if (fb->media_busy)
    return media_reply(fb, FUJI_MOUNT_BUSY);
  if (disk_in(fb))
    return media_reply(fb, FUJI_MOUNT_DISK_PRESENT);

  if (fb->n_busy) /* an N: answer still coming gives up the HTTP slot, as a mount gives it up to an N: OPEN */
  {
    flog(fb, "M: MOUNT stops the N: answer still coming (the N: unit then says 207)");
    n_cancel(fb);
    win_clear(fb);
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
  }
  strcpy(fb->media_sha, sha);
  media_file_name(url, fb->media_name, sizeof fb->media_name);
  fb->media_size = 0;
  fb->media_got = fb->media_blk_len = 0;
  fb->media_total = 0;
  fb->media_began = 0;
  memcpy(fb->media_h, SHA_INIT, sizeof fb->media_h);
  fb->media_busy = 1;
  fb->media_state = FUJI_MEDIA_DOWNLOADING;
  fb->media_err = FUJI_MERR_NONE;
  if (fb->host->http_start(fb->ctx, "GET", url, NULL, 0) != 0)
  {
    fb->media_busy = 0;
    fb->media_state = FUJI_MEDIA_IDLE;
    return media_reply(fb, FUJI_MOUNT_UNSUPPORTED);
  }
  flog(fb, "M: MOUNT %s", url);
  media_reply(fb, FUJI_MOUNT_STARTED);
}

static void media_status(fujibus_t *fb)
{
  uint8_t r[8 + 64];
  size_t nl = (fb->media_state == FUJI_MEDIA_MOUNTED) ? strlen(fb->media_name) : 0;
  r[0] = (uint8_t)fb->media_state;
  r[1] = (uint8_t)fb->media_err;
  r[2] = (uint8_t)disk_in(fb);
  r[3] = (uint8_t)nl;
  r[4] = (uint8_t)(fb->media_size & 0xFF);
  r[5] = (uint8_t)((fb->media_size >> 8) & 0xFF);
  r[6] = (uint8_t)((fb->media_size >> 16) & 0xFF);
  r[7] = (uint8_t)((fb->media_size >> 24) & 0xFF);
  memcpy(r + 8, fb->media_name, nl);
  send_reply(fb, FUJIBUS_DEV_MEDIA, ACK, r, 8 + nl);
}

static void media_eject(fujibus_t *fb)
{
  if (fb->media_busy)
    return media_reply(fb, FUJI_EJECT_BUSY);
  if (!disk_in(fb))
    return media_reply(fb, FUJI_EJECT_NO_DISK);
  if (!fb->host->media_eject || fb->host->media_eject(fb->ctx) != 0)
    return media_reply(fb, FUJI_EJECT_FAILED);
  if (fb->media_state == FUJI_MEDIA_MOUNTED)
    fb->media_state = FUJI_MEDIA_IDLE;
  media_reply(fb, FUJI_EJECT_OK);
}

static int begin_http(fujibus_t *fb, const char *method, int kind)
{
  char host[256];
  const char *url = strip_unit(fb->spec), *path = NULL;

  if (fb->media_busy) /* the host's one HTTP slot is about to be reused: the image will not arrive */
    media_abort(fb, FUJI_MERR_INTERRUPTED);

  if (fb->post_bad) /* the body to send was too long to keep */
  {
    flog(fb, "POST/PUT body was too long: not sent, answering status 207");
    win_clear(fb);
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }

  if (!parse_url(url, host, sizeof host, &path))
  {
    flog(fb, "only HTTP and HTTPS are handled; answering status 207");
    win_clear(fb);
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  {
    const char *h = host;
    size_t hl = strcspn(h, ":");
    if (strcmp(path, "/config") == 0 &&
        ((hl == 9 && strncmp(h, "127.0.0.1", 9) == 0) || (hl == 9 && strncasecmp(h, "localhost", 9) == 0)))
    {
      web_config(fb);
      win_clear(fb);
      fb->status = FUJI_ST_OK;
      fb->failed = 0;
      return 0;
    }
  }
  if (!fb->allow_local && fujibus_host_is_local(host))
  {
    flog(fb, "refusing %s: local or private address (set LISAEM_FUJINET_ALLOW_LOCAL=1 to allow)", host);
    win_clear(fb);
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  win_clear(fb);
  fb->acc_bad = 0;
  fb->waiting = 1;
  fb->n_busy = 1;
  fb->deferred_kind = kind;
  if (!fb->host || !fb->host->http_start ||
      fb->host->http_start(fb->ctx, method, url, fb->post, fb->post_len) != 0)
  {
    fb->waiting = 0;
    fb->n_busy = 0;
    fb->deferred_kind = 0;
    flog(fb, "could not start the HTTP request; answering status 207");
    fb->status = FUJI_ST_NOCONN;
    fb->failed = 1;
    return 0;
  }
  return 1;
}

static void send_status(fujibus_t *fb)
{
  size_t left = fb->data_len - fb->pos;
  int st = fb->status;
  uint8_t p[4];
  size_t w = left > 65535 ? 65535 : left;
  if (fb->is_open && left == 0 && st == FUJI_ST_OK && !fb->n_busy)
    st = FUJI_ST_EOF; /* the end: the request is over and everything has been read */
  p[0] = w & 0xFF;
  p[1] = (w >> 8) & 0xFF;
  p[2] = fb->n_busy ? 1 : 0; /* connected: more may come */
  p[3] = (uint8_t)st;
  VLOG(fb, "STATUS -> %u waiting, connected %d, status %d", (unsigned)w, p[2], st);
  send_reply(fb, 0x71, ACK, p, 4);
}

/* The reply held back for the OPEN (kind 1) or a POST/PUT's first STATUS (kind 2), now. */
static void send_deferred(fujibus_t *fb)
{
  int kind = fb->deferred_kind;
  fb->waiting = 0;
  fb->deferred_kind = 0;
  if (kind == 1)
    send_reply(fb, 0x71, ACK, NULL, 0); /* the OPEN reply */
  else if (kind == 2)
    send_status(fb); /* the first STATUS after a POST/PUT */
}

size_t fujibus_http_room(const fujibus_t *fb)
{
  if (!fb->n_busy || fb->acc_bad)
    return (size_t)-1; /* an M: download (streamed to the host), or pieces that are dropped */
  return FUJI_N_WINDOW - (fb->data_len - fb->pos);
}

void fujibus_http_body(fujibus_t *fb, const uint8_t *p, size_t n)
{
  if (!n)
    return;
  if (fb->media_busy && !fb->n_busy)
  {
    media_body(fb, p, n);
    return;
  }
  if (!fb->n_busy || fb->acc_bad)
    return;
  if (win_put(fb, p, n) != 0) /* more than the window (a host that ignored the room), or no memory: a hole would
                                 corrupt the answer, so it ends "no connection" */
  {
    flog(fb, "N: %u bytes do not fit the %u-byte window: the answer is dropped", (unsigned)n, (unsigned)FUJI_N_WINDOW);
    win_clear(fb);
    fb->acc_bad = 1;
    return;
  }
  if (fb->waiting && fb->data_len - fb->pos == FUJI_N_WINDOW && fb->host->http_cancel)
    send_deferred(fb); /* the window is full: the Lisa reads while the rest comes */
  else if (fb->status_held)
  {
    fb->status_held = 0;
    send_status(fb);
  }
}

void fujibus_http_done(fujibus_t *fb, int status, const uint8_t *data, size_t len)
{
  if (fb->media_busy && !fb->n_busy)
  {
    if (data && len && status == FUJI_ST_OK)
      media_body(fb, data, len); /* a host that has the whole body in hand */
    if (fb->media_busy)
      media_done(fb, status);
    return;
  }
  if (!fb->n_busy)
    return;
  fb->n_busy = 0;
  if (data && len && fb->waiting)
  {
    uint8_t *np = (uint8_t *)FB_MALLOC(len); /* a host that has the whole body in hand: used instead of any pieces */
    win_clear(fb);
    if (np)
    {
      memcpy(np, data, len);
      fb->data = np;
      fb->data_len = fb->data_cap = len;
    }
    else
      status = FUJI_ST_NOCONN;
  }
  else if (data && len && status == FUJI_ST_OK && !fb->acc_bad && win_put(fb, data, len) != 0)
    fb->acc_bad = 1; /* the rest of an answer already streaming, and it does not fit */
  if (fb->acc_bad)
  {
    fb->acc_bad = 0;
    win_clear(fb);
    status = FUJI_ST_NOCONN;
  }
  else if (status != FUJI_ST_OK && !fb->waiting)
  {
    /* cut short while the Lisa was reading: what is left is not to be read as if whole. The log says how much the
       Lisa loses (17 December 2026: its next READ is NAKed, which Lisa Store reports as "stopped half way") */
    flog(fb, "HTTP done: status %d in the middle of the answer: %u unread bytes dropped", status,
         (unsigned)(fb->data_len - fb->pos));
    win_clear(fb);
  }
  fb->status = status;
  fb->failed = (status != FUJI_ST_OK);
  flog(fb, "HTTP done: status %d, %u bytes waiting", status, (unsigned)(fb->data_len - fb->pos));
  if (fb->waiting)
    send_deferred(fb);
  else if (fb->status_held)
  {
    fb->status_held = 0;
    send_status(fb);
  }
}

/* ---- the clock device (0x45) ---------------------------------------------- */

struct fb_tm
{
  int year, mon, mday, hour, min, sec; /* mon 1..12 */
  char zone[8];                        /* "+hhmm" */
};

/* From the host's now() (UTC), or, on a hosted build without one, the C library's local time. */
static void clock_get(fujibus_t *fb, struct fb_tm *o)
{
#if __STDC_HOSTED__
  if (!fb->host || !fb->host->now)
  {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    o->year = tmv.tm_year + 1900;
    o->mon = tmv.tm_mon + 1;
    o->mday = tmv.tm_mday;
    o->hour = tmv.tm_hour;
    o->min = tmv.tm_min;
    o->sec = tmv.tm_sec;
    if (strftime(o->zone, sizeof o->zone, "%z", &tmv) == 0)
      strcpy(o->zone, "+0000");
    return;
  }
#endif
  {
    uint32_t t = (fb->host && fb->host->now) ? fb->host->now(fb->ctx) : 0;
    uint32_t days = t / 86400, rem = t % 86400;
    /* civil date from days since 1970-01-01 (Howard Hinnant's algorithm) */
    int64_t z = (int64_t)days + 719468, era = z / 146097;
    uint32_t doe = (uint32_t)(z - era * 146097);
    uint32_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    uint32_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint32_t mp = (5 * doy + 2) / 153;
    o->mday = (int)(doy - (153 * mp + 2) / 5 + 1);
    o->mon = (int)(mp < 10 ? mp + 3 : mp - 9);
    o->year = (int)(yoe + era * 400 + (o->mon <= 2));
    o->hour = (int)(rem / 3600);
    o->min = (int)(rem % 3600 / 60);
    o->sec = (int)(rem % 60);
    strcpy(o->zone, "+0000");
  }
}

/* ---- packet handling ----------------------------------------------------- */

static void handle(fujibus_t *fb, const uint8_t *pkt, size_t n)
{
  uint8_t dev, cmd, desc, z[FUJIBUS_MAX_PACKET];
  unsigned length;
  int npar;
  const uint8_t *params, *payload;
  size_t plen;

  if (fb->waiting)
    return; /* the Lisa shouldn't speak while we're fetching; the real device wouldn't answer either */
  if (n < 6)
  {
    flog(fb, "%u-byte packet, too short: no reply", (unsigned)n);
    return;
  }
  dev = pkt[0];
  cmd = pkt[1];
  length = pkt[2] | (pkt[3] << 8);
  desc = pkt[5];
  memcpy(z, pkt, n);
  z[4] = 0;
  if (length != n || fujibus_checksum(z, n) != pkt[4])
  {
    flog(fb, "bad frame (length says %u got %u, checksum %s): no reply", length, (unsigned)n,
         fujibus_checksum(z, n) == pkt[4] ? "ok" : "wrong");
    return;
  }
  VLOG(fb, "<- dev %02X cmd %02X desc %02X, %u bytes", dev, cmd, desc, (unsigned)n);
  if (fb->status_held) /* the Lisa gave up waiting for it: this packet is answered instead */
  {
    VLOG(fb, "the held STATUS is dropped: the Lisa spoke again");
    fb->status_held = 0;
  }
  npar = FIELD_BYTES[desc & 7];
  if ((size_t)(6 + npar) > n)
    return;
  params = pkt + 6;
  payload = pkt + 6 + npar;
  plen = n - 6 - npar;

  if (dev == 0x70)
  {
    if (cmd == 0x00)
    {
      uint8_t a[512];
      memset(a, 'A', sizeof a);
      VLOG(fb, "FujiNet ready? -> 512 A's");
      send_reply(fb, dev, ACK, a, sizeof a);
      return;
    }
    if (cmd == 0xE8)
    {
      uint8_t cfg[140];
      adapter_config(cfg);
      VLOG(fb, "adapter config?");
      send_reply(fb, dev, ACK, cfg, sizeof cfg);
      return;
    }
    if (cmd == 0xFA)
    {
      uint8_t c = 3;
      VLOG(fb, "WiFi status? -> 3 (connected)");
      send_reply(fb, dev, ACK, &c, 1);
      return;
    }
  }
  else if (dev == 0x45)
  {
    struct fb_tm tmv;
    if (npar < 1)
    {
      flog(fb, "clock command with no parameter byte: no reply");
      return;
    }
    clock_get(fb, &tmv);
    if (cmd == 0x93)
    {
      uint8_t c[6];
      c[0] = (uint8_t)tmv.mday;
      c[1] = (uint8_t)tmv.mon;
      c[2] = (uint8_t)(tmv.year - 2000);
      c[3] = (uint8_t)tmv.hour;
      c[4] = (uint8_t)tmv.min;
      c[5] = (uint8_t)tmv.sec;
      VLOG(fb, "clock? -> %04d-%02d-%02d %02d:%02d:%02d", tmv.year, tmv.mon, tmv.mday, tmv.hour, tmv.min, tmv.sec);
      send_reply(fb, dev, ACK, c, 6);
      return;
    }
    if (cmd == 0x49)
    {
      char txt[40];
      size_t l;
      fb_snprintf(txt, sizeof txt, "%04d-%02d-%02dT%02d:%02d:%02d%s", tmv.year, tmv.mon, tmv.mday, tmv.hour,
                  tmv.min, tmv.sec, tmv.zone);
      l = strlen(txt) + 1;
      send_reply(fb, dev, ACK, (uint8_t *)txt, l);
      return;
    }
  }
  else if (dev == 0x71)
  {
    switch (cmd)
    {
    case 0x4F: /* OPEN */
    {
      int mode;
      char spec[512];
      size_t sl;
      if (npar < 2)
      {
        flog(fb, "OPEN without its two parameters: no reply");
        return;
      }
      mode = params[0];
      sl = strnlen((const char *)payload, plen);
      if (sl >= sizeof spec)
        sl = sizeof spec - 1;
      memcpy(spec, payload, sl);
      spec[sl] = 0;
      reset_unit(fb);
      strcpy(fb->spec, spec);
      fb->is_open = 1;
      if (mode == 8 || mode == 12 || mode == 13 || mode == 14)
      {
        /* write / both / POST / PUT: the request goes out on the first STATUS in body mode */
        strcpy(fb->method, (mode == 13 || mode == 14) ? "POST" : "PUT");
        fb->pending_txn = 1;
        fb->status = FUJI_ST_OK;
        flog(fb, "OPEN mode %d (%s) %s -> ACK", mode, fb->method, spec);
        send_reply(fb, dev, ACK, NULL, 0);
        return;
      }
      flog(fb, "OPEN %s", spec);
      fb->status = FUJI_ST_OK;
      if (!begin_http(fb, "GET", 1))
        send_reply(fb, dev, ACK, NULL, 0); /* immediate (failure or local) answer */
      return;
    }
    case 0x53: /* STATUS */
      if (fb->pending_txn && fb->chan == 0)
      {
        fb->pending_txn = 0;
        if (begin_http(fb, fb->method, 2))
          return; /* reply deferred until the host finishes (or the window fills) */
      }
      if (fb->n_busy && fb->data_len == fb->pos)
      {
        fb->status_held = 1; /* "0 waiting" would read as the end: answered when bytes (or the end) come, */
        fb->held_at = fb->now_ms; /* or after FUJI_STATUS_HOLD_MS (fujibus_poll) */
        return;
      }
      send_status(fb);
      return;
    case 0x52: /* READ */
    {
      size_t want, left;
      if (npar < 2)
      {
        flog(fb, "READ without its count: no reply");
        return;
      }
      want = params[0] | (params[1] << 8);
      left = fb->data_len - fb->pos;
      if (!fb->is_open || want == 0 || want > left)
      {
        flog(fb, "READ %u but %u waiting (open=%d) -> NAK", (unsigned)want, (unsigned)left, fb->is_open);
        send_reply(fb, dev, NAK, NULL, 0);
        return;
      }
      send_reply(fb, dev, ACK, fb->data + fb->pos, want);
      fb->pos += want;
      if (fb->pos == fb->data_len)
        fb->pos = fb->data_len = 0; /* all read: the window starts again at its beginning */
      return;
    }
    case 0x57: /* WRITE */
      if (fb->is_open && (fb->chan == 4 || (fb->chan == 0 && fb->pending_txn && strcmp(fb->method, "PUT") == 0)))
      {
        /* too much for the card's pool, or no memory: a body with a hole must not be sent, so drop it all
         * (the WRITE is still ACKed) and let the request answer 207 without being sent */
        uint8_t *np = (fb->post_bad || plen > FUJI_N_MAX - fb->post_len)
                          ? NULL
                          : (uint8_t *)FB_REALLOC(fb->post, fb->post ? fb->post_len + 1 : 0, fb->post_len + plen + 1);
        if (np)
        {
          memcpy(np + fb->post_len, payload, plen);
          fb->post = np;
          fb->post_len += plen;
        }
        else if (!fb->post_bad)
        {
          FB_FREE(fb->post);
          fb->post = NULL;
          fb->post_len = 0;
          fb->post_bad = 1;
          flog(fb, "WRITE: body longer than %u bytes: the request will answer 207 unsent", (unsigned)FUJI_N_MAX);
        }
      }
      send_reply(fb, dev, ACK, NULL, 0);
      return;
    case 0x4D: /* SET_HTTP_MODE */
      if (npar < 2 || !fb->is_open)
      {
        send_reply(fb, dev, NAK, NULL, 0);
        return;
      }
      fb->chan = params[1];
      send_reply(fb, dev, ACK, NULL, 0);
      return;
    case 0x43: /* CLOSE */
    {
      int was_failed = fb->failed;
      reset_unit(fb);
      send_reply(fb, dev, was_failed ? NAK : ACK, NULL, 0);
      return;
    }
    default:
      break;
    }
  }
  else if (dev == FUJIBUS_DEV_MEDIA)
  {
    switch (cmd)
    {
    case 'M':
      media_mount(fb, payload, plen);
      return;
    case 'E':
      media_eject(fb);
      return;
    case 'S':
      media_status(fb);
      return;
    default:
      break;
    }
  }
  else
  {
    flog(fb, "unknown device %02X -> NAK", dev);
    send_reply(fb, 0x00, NAK, NULL, 0);
    return;
  }
  flog(fb, "device %02X command %02X not handled -> NAK", dev, cmd);
  send_reply(fb, dev, NAK, NULL, 0);
}

/* ---- public -------------------------------------------------------------- */

void fujibus_poll(fujibus_t *fb, uint32_t now_ms)
{
  fb->now_ms = now_ms;
  if (fb->status_held && now_ms - fb->held_at >= FUJI_STATUS_HOLD_MS)
  {
    fb->status_held = 0;
    send_status(fb); /* 0 waiting, connected, status 1: "ask again" */
  }
}

void fujibus_init(fujibus_t *fb, const fujibus_host_t *host, void *ctx)
{
  memset(fb, 0, sizeof *fb);
  fb->host = host;
  fb->ctx = ctx;
  strcpy(fb->method, "GET");
  fb->baud = 9600;
#if __STDC_HOSTED__
  {
    const char *e = getenv("LISAEM_FUJINET_ALLOW_LOCAL");
    fb->allow_local = (e && *e && strcmp(e, "0") != 0);
  }
#endif /* the card has no environment: set allow_local from its own configuration if it wants it */
}

void fujibus_free(fujibus_t *fb)
{
  win_clear(fb);
  FB_FREE(fb->post);
  fb->post = NULL;
}

void fujibus_rx_byte(fujibus_t *fb, uint8_t b)
{
  if (b == END)
  {
    if (fb->in_frame && fb->rx_len && !fb->overflow)
      handle(fb, fb->rx, fb->rx_len);
    fb->rx_len = 0;
    fb->esc = 0;
    fb->overflow = 0;
    fb->in_frame = 1; /* a closing C0 may also open the next frame */
    return;
  }
  if (!fb->in_frame)
    return; /* stray byte outside any frame */
  if (fb->esc)
  {
    b = (b == ESC_END) ? END : (b == ESC_ESC) ? ESC : b;
    fb->esc = 0;
  }
  else if (b == ESC)
  {
    fb->esc = 1;
    return;
  }
  if (fb->rx_len < sizeof fb->rx)
    fb->rx[fb->rx_len++] = b;
  else
    fb->overflow = 1;
}
