// SPDX-License-Identifier: GPL-2.0-or-later
// Does anything get through the tunnel? A network may let IKE through and drop
// the data, which is another kind of packet on the same port. So the engine asks
// the name server of the VPN something by itself: a question for a name and a
// ping. They go into the tunnel directly, past the routes and the firewall of
// this computer: an answer proves the way to the gateway and back, and that it
// is something of this computer if a person has no network all the same.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { PROBE_SIZE = 1500 };

typedef struct {
    uint8_t from[4];
    uint16_t port; // of ours, and the number of every question and every ping
    uint16_t count;
} probe_t;

// A question for the addresses of "name", or for the root when there is none.
// The length of the packet, 0 if it cannot be made.
size_t probe_question(probe_t* probe, uint8_t packet[PROBE_SIZE], const uint8_t to[4], const char* name);
// A ping. "size" is that of the whole packet: it must not be taken apart on the way.
// "steps": how many routers may pass it on.
size_t probe_ping(probe_t* probe, uint8_t packet[PROBE_SIZE], const uint8_t to[4], size_t size, uint8_t steps);

typedef enum {
    PROBE_NONE,    // somebody else's packet
    PROBE_NAME,    // a name server answered
    PROBE_PING,    // the ping came back, perhaps in pieces; "size" is what was sent
    PROBE_REFUSED, // somebody on the way complains about one of ours
} probe_answer_t;
probe_answer_t probe_answer(const probe_t* probe, const uint8_t* packet, size_t length, uint32_t* size);
