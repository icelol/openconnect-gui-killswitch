// SPDX-License-Identifier: GPL-2.0-or-later
#include "exchange.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failed;
#define CHECK(good) ((good) ? (void)0 : (void)(++failed, printf("line %d: %s\n", __LINE__, #good)))

typedef struct {
    uint8_t bytes[128];
    size_t size;
} packet_t;

static const uint8_t us[4] = { 10, 77, 0, 7 };

static packet_t ip(uint8_t protocol, const uint8_t from[4], const uint8_t to[4])
{
    packet_t one = { { 0x45 }, 40 };
    one.bytes[8] = 64;
    one.bytes[9] = protocol;
    memcpy(one.bytes + 12, from, 4);
    memcpy(one.bytes + 16, to, 4);
    return one;
}

static void ports(packet_t* one, uint16_t from, uint16_t to)
{
    one->bytes[20] = (uint8_t)(from >> 8), one->bytes[21] = (uint8_t)from;
    one->bytes[22] = (uint8_t)(to >> 8), one->bytes[23] = (uint8_t)to;
}

enum { SYN = 2, RST = 4, PSH = 8, ACK = 16 };

static packet_t tcp(const uint8_t from[4], uint16_t from_port, const uint8_t to[4], uint16_t to_port, uint8_t flags)
{
    packet_t one = ip(6, from, to);
    ports(&one, from_port, to_port);
    one.bytes[32] = 0x50;
    one.bytes[33] = flags;
    return one;
}

static packet_t udp(const uint8_t from[4], uint16_t from_port, const uint8_t to[4], uint16_t to_port)
{
    packet_t one = ip(17, from, to);
    ports(&one, from_port, to_port);
    return one;
}

static packet_t ping(const uint8_t from[4], const uint8_t to[4], uint8_t type, uint16_t number)
{
    packet_t one = ip(1, from, to);
    one.bytes[20] = type;
    one.bytes[24] = (uint8_t)(number >> 8), one.bytes[25] = (uint8_t)number;
    return one;
}

// What a router says about a packet that it does not pass on.
static packet_t complaint(const uint8_t router[4], uint8_t type, const packet_t* about)
{
    packet_t one = ip(1, router, us);
    one.bytes[20] = type;
    memcpy(one.bytes + 28, about->bytes, 28);
    one.size = 56;
    return one;
}

static exchanges_t all;
static int64_t now = 1000;
static bool out(packet_t one) { return exchange_sent(&all, one.bytes, one.size, now); }
static bool in(packet_t one) { return exchange_received(&all, one.bytes, one.size, now); }

int main(void)
{
    const uint8_t server[4] = { 192, 0, 2, 53 }, stranger[4] = { 192, 0, 2, 99 }, router[4] = { 198, 51, 100, 1 }, far[4] = { 203, 0, 113, 9 };

    // A question and its answer.
    CHECK(out(udp(us, 50000, server, 53)));
    CHECK(in(udp(server, 53, us, 50000)));
    CHECK(!in(udp(server, 53, us, 50001))); // to a port nobody asked from
    CHECK(!in(udp(far, 53, us, 50000)));    // from somebody nobody asked

    // Somebody who talks to whoever had this address before: nothing of it is
    // an answer, and what this computer says back is no question.
    CHECK(!in(udp(stranger, 7000, us, 161)));
    CHECK(!out(udp(us, 161, stranger, 7000)));
    CHECK(!in(udp(stranger, 7000, us, 161)));
    CHECK(!in(ping(stranger, us, 8, 7)));
    CHECK(!out(ping(us, stranger, 0, 7)));
    CHECK(!in(ping(stranger, us, 8, 7)));
    // Our own ping to the same computer is another matter.
    CHECK(out(ping(us, stranger, 8, 9)));
    CHECK(in(ping(stranger, us, 0, 9)));
    CHECK(!in(ping(stranger, us, 0, 10)));
    // And a ping of theirs with the very number of ours (Windows always takes 1)
    // is still a first word of theirs, and our echo no question.
    CHECK(!in(ping(stranger, us, 8, 9)));
    CHECK(!out(ping(us, stranger, 0, 9)));
    CHECK(in(ping(stranger, us, 0, 9)));

    // A connection we open.
    CHECK(out(tcp(us, 40000, server, 443, SYN)));
    CHECK(in(tcp(server, 443, us, 40000, SYN | ACK)));
    CHECK(out(tcp(us, 40000, server, 443, ACK)));
    CHECK(in(tcp(server, 443, us, 40000, ACK | PSH)));
    // A request of theirs for a connection that happens to have our numbers.
    CHECK(!in(tcp(server, 443, us, 40000, SYN)));
    // One that is opened to us: the whole of it is theirs.
    CHECK(!in(tcp(stranger, 51000, us, 22, SYN)));
    CHECK(!out(tcp(us, 22, stranger, 51000, SYN | ACK)));
    CHECK(!in(tcp(stranger, 51000, us, 22, ACK)));
    CHECK(!out(tcp(us, 22, stranger, 51000, ACK | PSH)));
    // The rest of a conversation with the one before us, and our refusal.
    CHECK(!in(tcp(stranger, 445, us, 52000, ACK | PSH)));
    CHECK(!out(tcp(us, 52000, stranger, 445, RST)));
    CHECK(!in(tcp(stranger, 445, us, 52000, ACK | PSH)));
    CHECK(!out(tcp(us, 52000, stranger, 445, RST | ACK)));
    CHECK(!in(tcp(stranger, 445, us, 52000, ACK | PSH)));
    // A conversation of ours that was forgotten: our next packet claims it.
    CHECK(!in(tcp(far, 443, us, 40001, ACK | PSH)));
    CHECK(out(tcp(us, 40001, far, 443, ACK)));
    CHECK(in(tcp(far, 443, us, 40001, ACK | PSH)));

    // A router on the way complains about a packet of ours: it got that far.
    const packet_t question = udp(us, 50002, far, 33434), reply = udp(us, 161, stranger, 7000);
    CHECK(out(question));
    CHECK(in(complaint(router, 11, &question)));
    CHECK(in(complaint(far, 3, &question)));
    CHECK(!in(complaint(router, 3, &reply)));                       // about what we said to the stranger
    CHECK(!in(complaint(router, 11, &(packet_t){ { 0x45 }, 40 }))); // about nothing
    CHECK(!in(complaint(router, 5, &question)));                    // a redirect is no complaint
    // Many routers send back the ports and nothing after them (RFC 792).
    const packet_t knock = tcp(us, 40005, far, 8443, SYN);
    CHECK(out(knock));
    CHECK(in(complaint(router, 3, &knock)));
    CHECK(!in(complaint(router, 3, &(packet_t){ .bytes = { 0x45, [9] = 6, [12] = 10, 77, 0, 7, 203, 0, 113, 9, 0x9c, 0x46, 0x20, 0xfc }, .size = 40 })));
    CHECK(!out(complaint(router, 3, &question)));                   // and ours want no answer

    // Pieces without ports, other families, rubbish.
    packet_t piece = udp(us, 50003, server, 53);
    piece.bytes[7] = 185;
    CHECK(!out(piece) && !in(piece));
    packet_t six = udp(us, 50004, server, 53);
    six.bytes[0] = 0x60;
    CHECK(!out(six) && !in(six));
    CHECK(!exchange_sent(&all, us, 4, now) && !exchange_received(&all, us, 4, now));
    packet_t cut = tcp(us, 40002, server, 443, SYN);
    cut.size = 30;
    CHECK(!out(cut) && !in(cut));
    packet_t options = tcp(us, 40003, server, 443, SYN); // a longer head: the ports are further back
    memmove(options.bytes + 24, options.bytes + 20, 20);
    options.bytes[0] = 0x46;
    options.size = 44;
    CHECK(out(options));
    packet_t back = tcp(server, 443, us, 40003, SYN | ACK);
    CHECK(in(back));

    // What is in use is kept, however much comes after it: a long download,
    // and thousands of names asked meanwhile.
    CHECK(out(tcp(us, 41000, far, 443, SYN)));
    for (int i = 0; i < 20000; ++i) {
        now += 50;
        const uint8_t other[4] = { 198, 18, (uint8_t)(i >> 8), (uint8_t)i };
        out(udp(us, (uint16_t)(20000 + i), other, 53));
        if (i % 20 == 0)
            CHECK(in(tcp(far, 443, us, 41000, ACK | PSH)) && out(tcp(us, 41000, far, 443, ACK)));
    }
    CHECK(in(tcp(far, 443, us, 41000, ACK | PSH)));
    // And what is long over makes room: the first question is forgotten by now.
    CHECK(!in(udp(server, 53, us, 50000)));

    // One ping number to every computer of a network at once (a sweep, and
    // Windows has one number for all): every echo is an answer.
    memset(&all, 0, sizeof(all));
    int answered = 0;
    for (int i = 1; i < 255; ++i)
        out(ping(us, (const uint8_t[]){ 192, 0, 2, (uint8_t)i }, 8, 1));
    for (int i = 1; i < 255; ++i)
        answered += in(ping((const uint8_t[]){ 192, 0, 2, (uint8_t)i }, us, 0, 1));
    CHECK(answered == 254);

    printf("%s\n", failed ? "failed" : "exchange: ok");
    return failed != 0;
}
