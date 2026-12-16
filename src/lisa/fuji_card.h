/*
 * Riptide - the Lisa's network card: the FujiNet on Serial B (15 December 2026).
 *
 * The owner asked for a FujiNet that the card carries in software, on the Lisa's Serial B. The host
 * (Aurora68's kernel) moves Serial B's bytes and the M: device's diskette images through
 * struct lisacard_serial (lisacard.h, in the LisaTCP extension of a version-3 block); this joins the
 * FujiBus responder (fujibus.c) and the HTTPS client (fuji_http.c) to it.
 * SPDX-License-Identifier: GPL-2.0-only
 */
#ifndef RT_LISA_FUJI_CARD_H
#define RT_LISA_FUJI_CARD_H
#include "lisacard.h"

/* One card turn's work, when s->magic matches and LISACARD_SB_H_ON is set: the Lisa's bytes in, the
   replies out (at most to_lisa_room), the HTTP client's poll, and the M: operations through media_op.
   Otherwise nothing is read from or written to the block (and a FujiNet that was running is dropped).
   An M: operation waits for the host's acknowledgment through card turns of its own (card_turn),
   so that the download is read no faster than the host takes it; the Lisa's bytes that arrive in those
   turns are kept and fed in afterwards. */
void fuji_card_turn(struct lisacard_serial *s);
/* 1 while a request runs, or replies wait for the Lisa and the host gave a whole turn's room: the card wants
   turns soon. */
int fuji_card_busy(void);
#endif
