/*
 * fujibus.h - FujiBus protocol responder for a serial FujiNet ("RS-232 FujiNet")
 *
 * Pure C, no emulator dependencies, so it can be unit tested on its own.
 *
 * The wire protocol is the one the Lisa tools by Tim O'Connor (LisaFuji, LisaCheckers
 * and others, https://github.com/GyroPilot/Apple-LisaFuji, MIT) speak to an RS-232
 * FujiNet, as reimplemented by his PCFuji.py test stand-in:
 *   - frames are delimited by 0xC0, with 0xC0 -> DB DC and 0xDB -> DB DD inside;
 *   - packet = device, command, length(lo,hi), checksum, descriptor, params, payload;
 *   - checksum = 8-bit one's complement sum over the packet with the checksum byte 0;
 *   - the Lisa always speaks first and gets one ACK (0x06) / NAK (0x15) reply.
 *
 * HTTP is done by the host through a callback; the reply to OPEN (or to the first
 * STATUS of a POST/PUT) is held back until the host calls fujibus_http_done().  The body of the
 * answer is handed over as it arrives, with fujibus_http_body(), and the request is then ended
 * with fujibus_http_done(fb, status, NULL, 0).
 *
 * Riptide (Lisa card), 16 December 2026: N: answers stream, so they may be of any size.  The responder
 * keeps at most FUJI_N_WINDOW bytes of an answer; a host that has http_cancel asks fujibus_http_room()
 * how much it may hand over (and leaves the rest with the network, whose window then closes).  The held
 * reply is sent once the answer is whole or the window is full, whichever comes first, so an answer
 * that fits the window looks exactly as before.  After that the Lisa reads while the rest arrives:
 * STATUS says what is in the window now, with byte 2 ("connected") 1 while more may come; a STATUS that
 * would say "0 waiting" while more may come is held until bytes (or the end) arrive, because Lisa
 * Store (and FujiNet programs like it) take "0 waiting" as the end; but no longer than FUJI_STATUS_HOLD_MS (a
 * host that calls fujibus_poll): then it says "0 waiting, connected, status 1", which a streaming client
 * (LisaChat) takes as "poll again", before its own 5 s wait for the reply runs out.  The end (136) comes only once the
 * request has finished and the window is drained; a failure mid-stream drops what is in the window
 * and STATUS says 207.  A host without http_cancel is given the window and no more (207 beyond it).
 *
 * Riptide (Lisa card), 15 December 2026: the M: device now streams.  The image is not kept here:
 * the host's media_begin / media_data / media_end see it as it arrives (the card has no room
 * for a second copy beside its network stack).  The freestanding build (the card's ARM image)
 * takes its clock from the host (the "now" member) and refuses IPv6 literals in
 * fujibus_host_is_local().
 *
 * SPDX-License-Identifier: GPL-2.0-only
 * Contributed by its author, Mike Wottle, from the LisaEm fuji-media fork.
 */
#ifndef FUJIBUS_H
#define FUJIBUS_H 1

#include <stddef.h>
#include <stdint.h>

#define FUJIBUS_MAX_PACKET 1100       /* largest packet we accept from the Lisa      */
#define FUJIBUS_TXQ_SIZE 8192         /* bytes of encoded reply waiting for the Lisa */

/* status codes the N: device reports in STATUS byte 3 */
#define FUJI_ST_OK 1
#define FUJI_ST_EOF 136
#define FUJI_ST_NOTFOUND 170
#define FUJI_ST_NOCONN 207

typedef struct fujibus fujibus_t;

typedef struct
{
  /* Begin an HTTP request.  Return 0 if it was started (the host must later call
   * fujibus_http_done()), nonzero if it could not be started (the Lisa sees status 207). */
  int (*http_start)(void *ctx, const char *method, const char *url,
                    const uint8_t *body, size_t body_len);
  /* Optional log sink; may be NULL. */
  void (*log)(void *ctx, const char *msg);
  /* M: (media) device.  All three are NULL on a host that cannot mount diskettes, and the
   * Lisa is then told "not supported". */
  int (*media_disk_present)(void *ctx);   /* 1 if a diskette is in the drive */
  /* A download is going to be mounted: called once, with the 84-byte Disk Copy 4.2 header already
   * checked, before the first media_data.  total is the whole image's size (at most FUJI_MEDIA_MAX).
   * 0 = accepted; nonzero refuses (the download is dropped and STATUS reports FUJI_MERR_INSERT). */
  int (*media_begin)(void *ctx, const char *name, uint32_t total);
  /* The next bytes of the image, in order, from the first byte of the header.  0 = taken; nonzero
   * aborts the mount (media_end(ctx, 0) follows). */
  int (*media_data)(void *ctx, const uint8_t *p, size_t n);
  /* The download is over.  ok 1: every byte arrived, the size matched and the SHA-256 (if one was
   * given) too: return 0 if the image was inserted, else a FUJI_MERR_* code (FUJI_MERR_INSERT for
   * "a diskette is in the drive"), which STATUS then reports.  ok 0: the host discards what it got
   * (return value ignored).  Called exactly once per MOUNT whose download was started (not when http_start itself fails inside MOUNT: no request exists then), as the last word on it: media_begin
   * came before it unless the header was refused (not DC42, too big), HTTP failed or the request
   * was displaced by an N: one, so a host must accept an end with nothing open.
   *
   * CANCEL: media_end(ctx, 0) also means "stop the transfer": the host must cancel the in-flight HTTP
   * request synchronously, so that no fujibus_http_body / fujibus_http_done call arrives for it
   * afterwards (there is no request id: late pieces would land in the next request's answer).
   * It is called before the responder starts a displacing N: request's http_start.  The request may
   * already have finished (it can fail, or end, before the responder judges the whole image), so the
   * host's cancel must tolerate that. */
  int (*media_end)(void *ctx, int ok);
  int (*media_eject)(void *ctx);          /* 0 = ejected */
  /* Optional: seconds since 1970-01-01 UTC for the clock device (0x45).  NULL on a hosted build
   * means the C library's clock (local time); NULL on the freestanding build means 1970. */
  uint32_t (*now)(void *ctx);
  /* Optional, and what makes N: answers stream (16 December 2026): stop the request begun by http_start
   * now, synchronously, so that no fujibus_http_body / fujibus_http_done comes for it afterwards.  The
   * responder calls it when the Lisa CLOSEs or OPENs again, or MOUNTs, while an N: answer is still coming.
   * A host that has it must not hand over more than fujibus_http_room() allows. */
  void (*http_cancel)(void *ctx);
} fujibus_host_t;

/* ---- M: (media) device, device byte 0x6D ------------------------------------------
 * Commands (the Lisa speaks first, one reply each, ACK or NAK as on the other devices):
 *   'M' MOUNT   payload "<format>\0<sha256 hex or empty>\0<https url>\0"
 *               ACK + 1 byte FUJI_MOUNT_*.  Only started (0) means a download is under way.
 *   'E' EJECT   ACK + 1 byte FUJI_EJECT_*.  OK means "eject requested": in LisaEm that is the eject-button
 *               interrupt, and the Lisa OS unclamps the disk a moment later, so poll STATUS until
 *               disk_in_drive is 0 before sending MOUNT.
 *   'S' STATUS  ACK + [state, error, disk_in_drive, name_len, size(4, little endian), name...]
 *               name and size describe the mounted image.
 * The download goes through the host's http_start (so N: and M: share one HTTP slot), is
 * capped at FUJI_MEDIA_MAX bytes, checked as a Disk Copy 4.2 image, optionally against its
 * SHA-256, and streamed to the host's media_begin / media_data / media_end. */
#define FUJIBUS_DEV_MEDIA 0x6D
#define FUJI_MEDIA_MAX (1024 * 1024)
#define FUJI_N_MAX (128 * 1024) /* longest POST/PUT body kept (the Lisa WRITEs it whole before it is sent) */
/* most bytes of an N: answer held at once (16 December 2026).  The card's pool is shared with its TCP stack and
 * TLS; and STATUS's count stays below 32768 for programs that read it as a 16-bit integer. */
#define FUJI_N_WINDOW 32767
/* longest a STATUS is held for bytes (fix round 1): below the 5 s the Lisa programs wait for a reply */
#define FUJI_STATUS_HOLD_MS 3000

#define FUJI_MOUNT_STARTED 0
#define FUJI_MOUNT_DISK_PRESENT 1
#define FUJI_MOUNT_BUSY 2
#define FUJI_MOUNT_BAD_REQUEST 3 /* bad url (not https, local, odd characters) or bad sha256 */
#define FUJI_MOUNT_BAD_FORMAT 4
#define FUJI_MOUNT_UNSUPPORTED 5 /* the host cannot mount, or could not start the download */

#define FUJI_EJECT_OK 0
#define FUJI_EJECT_NO_DISK 1
#define FUJI_EJECT_BUSY 2
#define FUJI_EJECT_FAILED 3

#define FUJI_MEDIA_IDLE 0
#define FUJI_MEDIA_DOWNLOADING 1
#define FUJI_MEDIA_MOUNTED 2
#define FUJI_MEDIA_ERROR 3

#define FUJI_MERR_NONE 0
#define FUJI_MERR_DOWNLOAD 1    /* no answer, or an HTTP error */
#define FUJI_MERR_TOO_BIG 2
#define FUJI_MERR_NOT_DC42 3
#define FUJI_MERR_SHA256 4
#define FUJI_MERR_INSERT 5      /* the host could not insert it (a diskette arrived meanwhile), or refused it */
#define FUJI_MERR_INTERRUPTED 6 /* an N: request took the HTTP slot */

struct fujibus
{
  const fujibus_host_t *host;
  void *ctx;

  /* deframer */
  uint8_t rx[FUJIBUS_MAX_PACKET];
  size_t rx_len;
  int in_frame, esc, overflow;

  /* encoded reply bytes for the Lisa (ring) */
  uint8_t tx[FUJIBUS_TXQ_SIZE];
  size_t tx_head, tx_count;

  /* N1: network unit */
  int is_open, failed, waiting; /* waiting: an HTTP request is in flight */
  uint8_t *data; /* the answer's window: bytes pos..data_len are the Lisa's to READ (at most FUJI_N_WINDOW) */
  size_t data_len, pos, data_cap;
  int n_busy; /* an N: request is in flight: the host still owes fujibus_http_done (16 December 2026) */
  int status_held; /* a STATUS that would have said "0 waiting" while more may come: answered when bytes come */
  uint32_t now_ms, held_at; /* the host's clock at its last fujibus_poll; when the STATUS was held */
  int post_bad; /* a POST/PUT body outgrew FUJI_N_MAX or memory: the request answers 207 unsent */
  int acc_bad; /* the answer outgrew the window (a host that ignored the room) or memory: it ends 207 */
  int status;
  char method[8];
  int chan; /* 0 body, 4 post data */
  int pending_txn; /* POST/PUT waiting for first STATUS in body mode */
  char spec[512];
  uint8_t *post;
  size_t post_len;
  int deferred_kind; /* what to reply with when http completes: 0 none, 1 OPEN(ACK), 2 STATUS */

  /* M: media device */
  int media_state, media_err, media_busy; /* media_busy: our download is the one in flight */
  char media_sha[65];
  char media_name[64];
  uint32_t media_size;
  /* the download in progress */
  uint8_t media_hdr[84];
  size_t media_got;            /* body bytes taken so far */
  uint32_t media_total;        /* the image's size, from its header (once media_got >= 84) */
  int media_began;             /* media_begin was called */
  uint32_t media_h[8];         /* SHA-256 state */
  uint8_t media_blk[64];
  size_t media_blk_len;

  int baud; /* last serial_baud= seen on /config; informational */
  int allow_local; /* LISAEM_FUJINET_ALLOW_LOCAL: let the Lisa reach local/private addresses */
  int verbose; /* 18 December 2026: log every packet, STATUS answer and poll (0: only OPENs, ends, mounts and
                * failures); set it after fujibus_init */
};

void fujibus_init(fujibus_t *fb, const fujibus_host_t *host, void *ctx);
void fujibus_free(fujibus_t *fb);

/* Feed one byte that the Lisa transmitted. */
void fujibus_rx_byte(fujibus_t *fb, uint8_t b);

/* Next byte to send to the Lisa, or -1 if none is ready. */
int fujibus_tx_pop(fujibus_t *fb);

/* A piece of the answer's body, in order.  Call it any number of times between http_start and
 * fujibus_http_done().  For an N: answer n must be no more than fujibus_http_room() said. */
void fujibus_http_body(fujibus_t *fb, const uint8_t *p, size_t n);

/* How many body bytes fujibus_http_body may be given now (16 December 2026): what the N: window has room for
 * (0 while it is full: the host should then leave the rest with the network until the Lisa READs), or
 * (size_t)-1 when no N: answer is being collected (an M: download is streamed on to the host as it comes;
 * with nothing in flight pieces are dropped). */
size_t fujibus_http_room(const fujibus_t *fb);

/* Host finished the request begun via http_start.  status is FUJI_ST_*.  The body came through
 * fujibus_http_body(), so data is normally NULL; a host that has the whole body in hand may still
 * pass it here (it is then used instead of any pieces). */
void fujibus_http_done(fujibus_t *fb, int status, const uint8_t *data, size_t len);

/* The host's clock, in milliseconds (any origin, wrapping): call it every turn.  A held STATUS is answered
 * once it has waited FUJI_STATUS_HOLD_MS.  A host that never calls it holds a STATUS until bytes or the end. */
void fujibus_poll(fujibus_t *fb, uint32_t now_ms);

/* 1 if a URL authority (host[:port], maybe with userinfo) is one the host should not fetch for the Lisa. */
int fujibus_host_is_local(const char *authority);

/* 1 if an address (len 4: IPv4, len 16: IPv6, network order) is one the host should not reach for the
 * Lisa: the rule fujibus_host_is_local() applies to literals (IPv4-mapped and other non-global IPv6
 * addresses count as local).  Riptide's card checks each resolved address with it. */
int fujibus_addr_is_local(const uint8_t *a, size_t len);

/* SHA-256 of a buffer (used to check downloaded images). */
void fujibus_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* Exposed for tests. */
uint8_t fujibus_checksum(const uint8_t *buf, size_t n);

#endif
