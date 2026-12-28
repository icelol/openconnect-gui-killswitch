// SPDX-License-Identifier: GPL-2.0-or-later
// Who said the first word.
//
// What comes out of the tunnel proves that data gets through only when it
// answers something that went in. A computer of the office that still talks to
// whoever had this address before proves the way here and nothing else, and what
// this computer says back to it (a refusal, an echo) is no question of ours. So
// of every exchange it is kept who began it.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { EXCHANGE_PLACES = 4096 };

// All zero: nothing known. Two threads may use one at the same time, the one
// that reads the tunnel and the one that fills it.
typedef struct {
    uint64_t places[EXCHANGE_PLACES];
} exchanges_t;

// A packet of this computer on its way into the tunnel. True: somebody should
// answer it. Not what it says in an exchange that the other side began, not a
// refusal, not a complaint, not the later pieces of a large packet.
bool exchange_sent(exchanges_t* all, const uint8_t* packet, size_t size, int64_t milliseconds);

// A packet out of the tunnel. True: it answers one of this computer, or it is
// the complaint of a router about one.
bool exchange_received(exchanges_t* all, const uint8_t* packet, size_t size, int64_t milliseconds);
