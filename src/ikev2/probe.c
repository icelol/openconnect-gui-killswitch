// SPDX-License-Identifier: GPL-2.0-or-later
#include "probe.h"
#include <string.h>

enum { IP = 20, UDP = 8, ICMP = 8, DNS = 12, PROTOCOL_ICMP = 1, PROTOCOL_UDP = 17 };

static void put16(uint8_t* at, unsigned value) { at[0] = (uint8_t)(value >> 8); at[1] = (uint8_t)value; }
static unsigned get16(const uint8_t* at) { return (unsigned)at[0] << 8 | at[1]; }

static uint32_t add(uint32_t sum, const uint8_t* data, size_t length)
{
    for (size_t i = 0; i + 1 < length; i += 2)
        sum += get16(data + i);
    return length & 1 ? sum + ((uint32_t)data[length - 1] << 8) : sum;
}
static unsigned folded(uint32_t sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

static void header(probe_t* probe, uint8_t* packet, const uint8_t to[4], uint8_t protocol, size_t length, uint8_t steps)
{
    memset(packet, 0, IP);
    packet[0] = 0x45;
    put16(packet + 2, (unsigned)length);
    put16(packet + 4, ++probe->count);
    packet[6] = 0x40; // not to be taken apart
    packet[8] = steps;
    packet[9] = protocol;
    memcpy(packet + 12, probe->from, 4);
    memcpy(packet + 16, to, 4);
    put16(packet + 10, folded(add(0, packet, IP)));
}

size_t probe_question(probe_t* probe, uint8_t packet[PROBE_SIZE], const uint8_t to[4], const char* name)
{
    uint8_t *udp = packet + IP, *dns = udp + UDP, *at = dns + DNS;
    memset(udp, 0, UDP + DNS);
    put16(dns, probe->port);
    dns[2] = probe->count >> 1 & 1; // "ask others if you must" and "only what you know" in turn: some
                                    // servers are slow with the one and some deaf to the other
    dns[5] = 1; // one question
    for (const char* label = name ? name : ""; *label;) {
        const size_t length = strcspn(label, ".");
        if (!length || length > 63 || at + length + 6 > packet + 512)
            return 0;
        *at++ = (uint8_t)length;
        memcpy(at, label, length);
        at += length;
        label += length;
        label += *label == '.';
    }
    *at++ = 0;
    put16(at, name && *name ? 1 /* A */ : 2 /* NS */);
    put16(at + 2, 1);
    at += 4;
    const size_t length = (size_t)(at - udp);
    put16(udp, probe->port);
    put16(udp + 2, 53);
    put16(udp + 4, (unsigned)length);
    header(probe, packet, to, PROTOCOL_UDP, IP + length, 64);
    const unsigned sum = folded(add(add(PROTOCOL_UDP + (uint32_t)length, packet + 12, 8), udp, length));
    put16(udp + 6, sum ? sum : 0xffff);
    return IP + length;
}

size_t probe_ping(probe_t* probe, uint8_t packet[PROBE_SIZE], const uint8_t to[4], size_t size, uint8_t steps)
{
    uint8_t* icmp = packet + IP;
    if (size < IP + ICMP || size > PROBE_SIZE)
        return 0;
    header(probe, packet, to, PROTOCOL_ICMP, size, steps);
    memset(icmp, 0, size - IP);
    icmp[0] = 8;
    put16(icmp + 4, probe->port);
    put16(icmp + 6, (unsigned)size); // comes back, also when the answer comes in pieces
    for (size_t i = ICMP; i < size - IP; ++i)
        icmp[i] = (uint8_t)i;
    put16(icmp + 2, folded(add(0, icmp, size - IP)));
    return size;
}

probe_answer_t probe_answer(const probe_t* probe, const uint8_t* packet, size_t length, uint32_t* size)
{
    if (!probe->port || length < IP + ICMP || packet[0] >> 4 != 4 || memcmp(packet + 16, probe->from, 4))
        return PROBE_NONE;
    const size_t head = (size_t)(packet[0] & 15) * 4;
    if (head < IP || length < head + ICMP || (get16(packet + 6) & 0x1fff))
        return PROBE_NONE;
    const uint8_t* inside = packet + head;
    // The system may use the same port for a question of its own.
    if (packet[9] == PROTOCOL_UDP)
        return get16(inside) == 53 && get16(inside + 2) == probe->port && length >= head + UDP + DNS && get16(inside + UDP) == probe->port
            ? PROBE_NAME : PROBE_NONE;
    if (packet[9] != PROTOCOL_ICMP)
        return PROBE_NONE;
    if (inside[0] == 0) {
        *size = get16(inside + 6);
        return get16(inside + 4) == probe->port ? PROBE_PING : PROBE_NONE;
    }
    // "No way there", "forbidden", "too long": about the packet inside.
    if (inside[0] != 3 && inside[0] != 11)
        return PROBE_NONE;
    const uint8_t* ours = inside + ICMP;
    if (length < head + ICMP + IP + ICMP || ours[0] != 0x45 || memcmp(ours + 12, probe->from, 4))
        return PROBE_NONE;
    return (ours[9] == PROTOCOL_UDP && get16(ours + IP) == probe->port && get16(ours + IP + 2) == 53)
            || (ours[9] == PROTOCOL_ICMP && ours[IP] == 8 && get16(ours + IP + 4) == probe->port)
        ? PROBE_REFUSED : PROBE_NONE;
}
