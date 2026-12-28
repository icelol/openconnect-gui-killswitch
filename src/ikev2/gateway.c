// SPDX-License-Identifier: GPL-2.0-or-later
#include "gateway.h"
#include "platform.h"
#include <string.h>
#ifdef _WIN32
#include <winsock2.h>
typedef int address_length_t;
#define close closesocket
#else
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int SOCKET;
typedef socklen_t address_length_t;
#define INVALID_SOCKET (-1)
#endif

static const uint16_t ports[GATEWAY_PORTS] = { 4500, 500 };

size_t gateway_question(uint8_t question[GATEWAY_QUESTION], const uint8_t cookie[8], uint16_t port)
{
    // On port 4500 four zeros tell IKE from ESP.
    const size_t start = port == 500 ? 0 : 4;
    uint8_t* header = question + start;
    memset(question, 0, GATEWAY_QUESTION);
    memcpy(header, cookie, 8); // our SPI; that of the gateway stays zero
    header[17] = 0x30;         // version 3.0
    header[18] = 34;           // IKE_SA_INIT
    header[19] = 0x08;         // from the initiator
    header[27] = 28;           // the length: a header and nothing else
    return start + 28;
}

bool gateway_answered(const uint8_t* packet, size_t length, const uint8_t cookie[8])
{
    if (length >= 32 && !memcmp(packet, "\0\0\0\0", 4)) {
        packet += 4;
        length -= 4;
    }
    return length >= 28 && !memcmp(packet, cookie, 8) && packet[17] >> 4 == 2 && (packet[19] & 0x20);
}

bool gateway_find(gateway_t* gateway, int milliseconds)
{
    static const int repeats[] = { 0, 400, 1000 }; // a datagram may be lost
    uint8_t cookie[8], packet[2048];
    const int64_t started = platform_clock();
    int sent = 0, best = GATEWAY_ADDRESSES * GATEWAY_PORTS;
    int64_t settle = 0;
    if (!platform_random(cookie, sizeof(cookie)))
        return false;
    const SOCKET question = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (question == INVALID_SOCKET)
        return false;
    for (;;) {
        const int64_t now = platform_clock() - started;
        // The first one to answer is not always the first of the list. The
        // others get a moment: their order holds what was learned before.
        if (best < GATEWAY_ADDRESSES * GATEWAY_PORTS && (best == 0 || now >= settle))
            break;
        if (now >= milliseconds)
            break;
        if (sent < (int)(sizeof(repeats) / sizeof(*repeats)) && now >= repeats[sent]) {
            for (int a = 0; a < gateway->count; ++a)
                for (int p = 0; p < GATEWAY_PORTS; ++p) {
                    uint8_t text[GATEWAY_QUESTION];
                    struct sockaddr_in to;
                    memset(&to, 0, sizeof(to));
                    to.sin_family = AF_INET;
                    to.sin_port = htons(ports[p]);
                    memcpy(&to.sin_addr, gateway->addresses[a], 4);
                    const size_t length = gateway_question(text, cookie, ports[p]);
                    // Not even sent in a network without a way there; that is
                    // the same as no answer.
                    (void)sendto(question, (const char*)text, (int)length, 0, (struct sockaddr*)&to, sizeof(to));
                }
            ++sent;
        }
        fd_set readable;
        struct timeval wait = { 0, 20000 };
        FD_ZERO(&readable);
        FD_SET(question, &readable);
        if (select((int)question + 1, &readable, NULL, NULL, &wait) <= 0)
            continue;
        struct sockaddr_in from;
        address_length_t size = sizeof(from);
        const int length = (int)recvfrom(question, (char*)packet, sizeof(packet), 0, (struct sockaddr*)&from, &size);
        if (length <= 0 || !gateway_answered(packet, (size_t)length, cookie))
            continue;
        for (int a = 0; a < gateway->count; ++a)
            for (int p = 0; p < GATEWAY_PORTS; ++p)
                if (!memcmp(&from.sin_addr, gateway->addresses[a], 4) && from.sin_port == htons(ports[p])
                    && a * GATEWAY_PORTS + p < best) {
                    if (best == GATEWAY_ADDRESSES * GATEWAY_PORTS)
                        settle = platform_clock() - started + 60;
                    best = a * GATEWAY_PORTS + p;
                }
    }
    close(question);
    if (best == GATEWAY_ADDRESSES * GATEWAY_PORTS)
        return false;
    gateway->found = best / GATEWAY_PORTS;
    gateway->port = ports[best % GATEWAY_PORTS];
    return true;
}
