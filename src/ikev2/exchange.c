// SPDX-License-Identifier: GPL-2.0-or-later
#include "exchange.h"
#include <string.h>

// One place: the other side, the port (or the number of the ping) on this side
// and the kind in the upper 50 bits; below them, in 12 bits, when it was last
// seen, and in the last two who began. Four places are searched for one
// exchange, and the one that was not seen for the longest makes room.
enum { OURS = 1, KNOWN = 2, SEEN = 0x3ffc, WAYS = 4, PROTOCOL_ICMP = 1, PROTOCOL_TCP = 6, PROTOCOL_UDP = 17, TCP_SYN = 2, TCP_RST = 4, TCP_ACK = 16 };
enum { KIND_TCP = 1, KIND_UDP, KIND_PING, KIND_SHIFT = 14 };
#define EXCHANGE (~0x3fffull)

// 0: nothing to tell exchanges apart by. "begins": this packet may be the first
// word of one. "expects": somebody should answer it. "quoted": the beginning of
// a packet as a router sends it back, which may be the ports and no more.
static uint64_t exchange_of(const uint8_t* packet, size_t size, bool outbound, bool quoted, bool* begins, bool* expects)
{
    *begins = *expects = false;
    if (size < 20 || packet[0] >> 4 != 4)
        return 0;
    const size_t head = (size_t)(packet[0] & 15) * 4;
    const uint8_t protocol = packet[9];
    // The later pieces of a large packet carry no ports.
    if (head < 20 || size < head + 8 || (packet[6] & 0x1f) || packet[7])
        return 0;
    uint32_t peer;
    memcpy(&peer, packet + (outbound ? 16 : 12), 4);
    uint16_t port;
    uint64_t kind;
    if (protocol == PROTOCOL_TCP) {
        if (size < head + 14 && !quoted)
            return 0;
        const uint8_t flags = size < head + 14 ? 0 : packet[head + 13];
        // A refusal begins nothing and wants no answer. Of what comes in only a
        // request for a connection is a first word: anything else in the middle
        // of a conversation we have forgotten is claimed by our next packet.
        *expects = !(flags & TCP_RST);
        *begins = outbound ? *expects : (flags & (TCP_SYN | TCP_ACK | TCP_RST)) == TCP_SYN;
        memcpy(&port, packet + head + (outbound ? 0 : 2), 2);
        kind = KIND_TCP;
    } else if (protocol == PROTOCOL_UDP) {
        *begins = *expects = true;
        memcpy(&port, packet + head + (outbound ? 0 : 2), 2);
        kind = KIND_UDP;
    } else if (protocol == PROTOCOL_ICMP && (packet[head] == 8 || packet[head] == 0)) {
        *begins = *expects = packet[head] == 8; // an echo alone begins nothing
        memcpy(&port, packet + head + 4, 2);
        kind = KIND_PING;
    } else {
        return 0;
    }
    return (uint64_t)peer << 32 | (uint64_t)port << 16 | kind << KIND_SHIFT;
}

// Only the uppermost bits of the product have something of every bit of the
// exchange: with others, the neighbours of one network all meet in one place.
enum { SET_BITS = 10 };
_Static_assert(EXCHANGE_PLACES == WAYS << SET_BITS, "the places are sets of four");
static uint64_t mixed(uint64_t exchange) { return exchange * 0x9e3779b97f4a7c15ull; }

static uint64_t* places_of(exchanges_t* all, uint64_t exchange)
{
    return all->places + (size_t)(mixed(exchange) >> (64 - SET_BITS)) * WAYS;
}

// Half a second each. After half an hour they come round, which makes one that
// is long gone look fresh for a moment and nothing worse.
static uint64_t stamp(int64_t milliseconds) { return ((uint64_t)(milliseconds >> 9) << 2) & SEEN; }

static int known(exchanges_t* all, uint64_t exchange, int64_t milliseconds)
{
    uint64_t* places = places_of(all, exchange);
    for (int i = 0; i < WAYS; ++i) {
        const uint64_t one = __atomic_load_n(&places[i], __ATOMIC_RELAXED);
        if ((one & EXCHANGE) != exchange || !(one & KNOWN))
            continue;
        // Only if it is still there: the other thread may have given the place
        // to another exchange meanwhile, and that one must not be undone.
        uint64_t expected = one;
        const uint64_t seen = (one & ~(uint64_t)SEEN) | stamp(milliseconds);
        if (seen != one)
            __atomic_compare_exchange_n(&places[i], &expected, seen, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED);
        return (int)(one & (OURS | KNOWN));
    }
    return 0;
}

static void begin(exchanges_t* all, uint64_t exchange, bool ours, int64_t milliseconds)
{
    uint64_t* places = places_of(all, exchange);
    const uint64_t now = stamp(milliseconds);
    // Of several that are equally old not always the same one goes.
    const int first = (int)(mixed(exchange) >> (62 - SET_BITS)) % WAYS;
    int oldest = first;
    uint64_t age = 0;
    for (int n = 0; n < WAYS; ++n) {
        const int i = (first + n) % WAYS;
        const uint64_t one = __atomic_load_n(&places[i], __ATOMIC_RELAXED);
        if (!(one & KNOWN)) {
            oldest = i;
            break;
        }
        const uint64_t passed = (now - (one & SEEN)) & SEEN;
        if (passed > age) {
            age = passed;
            oldest = i;
        }
    }
    __atomic_store_n(&places[oldest], exchange | now | KNOWN | (ours ? OURS : 0), __ATOMIC_RELAXED);
}

bool exchange_sent(exchanges_t* all, const uint8_t* packet, size_t size, int64_t milliseconds)
{
    bool begins, expects;
    const uint64_t exchange = exchange_of(packet, size, true, false, &begins, &expects);
    if (!exchange)
        return false;
    const int has = known(all, exchange, milliseconds);
    if (!has && begins)
        begin(all, exchange, true, milliseconds);
    return expects && (has ? (has & OURS) != 0 : begins);
}

bool exchange_received(exchanges_t* all, const uint8_t* packet, size_t size, int64_t milliseconds)
{
    bool begins, expects;
    const uint64_t exchange = exchange_of(packet, size, false, false, &begins, &expects);
    if (exchange) {
        const int has = known(all, exchange, milliseconds);
        if (!has && begins)
            begin(all, exchange, false, milliseconds);
        // A ping or a request for a connection is a first word of theirs, also
        // from somebody we have talked to with the same numbers. Of UDP nobody
        // can tell.
        const bool theirs = begins && (exchange >> KIND_SHIFT & 3) != KIND_UDP;
        return (has & OURS) != 0 && !theirs;
    }
    if (size < 20 || packet[0] >> 4 != 4 || packet[9] != PROTOCOL_ICMP)
        return false;
    const size_t head = (size_t)(packet[0] & 15) * 4;
    if (head < 20 || size < head + 8 + 28 || (packet[head] != 3 && packet[head] != 11 && packet[head] != 12))
        return false;
    // The packet it complains about, as it left: that one was outbound.
    const uint64_t about = exchange_of(packet + head + 8, size - head - 8, true, true, &begins, &expects);
    return about && (known(all, about, milliseconds) & OURS) != 0;
}
