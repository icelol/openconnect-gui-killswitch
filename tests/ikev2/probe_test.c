// SPDX-License-Identifier: GPL-2.0-or-later
#include "probe.h"
#include <stdio.h>
#include <string.h>

static int failed;
#define CHECK(good) ((good) ? (void)0 : (void)(++failed, printf("line %d: %s\n", __LINE__, #good)))

static unsigned sum_of(const uint8_t* data, size_t length, unsigned sum)
{
    for (size_t i = 0; i < length; ++i)
        sum += i & 1 ? data[i] : (unsigned)data[i] << 8;
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return sum;
}

int main(void)
{
    const uint8_t server[4] = { 192, 0, 2, 53 };
    uint8_t packet[PROBE_SIZE], back[PROBE_SIZE];
    uint32_t size_back = 0;
    probe_t probe = { { 10, 77, 0, 7 }, 50001, 0 }, other = { { 10, 77, 0, 7 }, 50002, 0 }, none = { { 10, 77, 0, 7 }, 0, 0 };

    size_t length = probe_question(&probe, packet, server, "corp.example.com");
    CHECK(length == 20 + 8 + 12 + 18 + 4 && packet[2] * 256u + packet[3] == length);
    CHECK(sum_of(packet, 20, 0) == 0xffff);
    CHECK(sum_of(packet + 20, length - 20, sum_of(packet + 12, 8, 17 + (unsigned)length - 20)) == 0xffff);
    CHECK(!memcmp(packet + 40, "\x04" "corp" "\x07" "example" "\x03" "com" "\0" "\0\1" "\0\1", 22));
    // Back again: the ends change places.
    memcpy(back, packet, length);
    memcpy(back + 12, packet + 16, 4);
    memcpy(back + 16, packet + 12, 4);
    memcpy(back + 20, packet + 22, 2);
    memcpy(back + 22, packet + 20, 2);
    CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_NAME);
    CHECK(probe_answer(&other, back, length, &size_back) == PROBE_NONE && probe_answer(&none, back, length, &size_back) == PROBE_NONE);
    CHECK(probe_answer(&probe, packet, length, &size_back) == PROBE_NONE); // on its way out
    back[29] ^= 1;
    CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_NONE); // to a question of the system from the same port
    back[29] ^= 1;
    back[16] ^= 1;
    CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_NONE); // for somebody else
    CHECK(probe_question(&probe, packet, server, "") == 20 + 8 + 12 + 5 && packet[40] == 0 && packet[42] == 2);
    CHECK(probe_question(&probe, packet, server, "a..b") == 0);
    char label[70];
    memset(label, 'x', sizeof(label));
    label[69] = 0;
    CHECK(probe_question(&probe, packet, server, label) == 0);

    for (size_t size = 0; size <= PROBE_SIZE + 1; size += size == 100 ? 1300 : 25) {
        length = probe_ping(&probe, packet, server, size, 64);
        CHECK(length == (size < 28 || size > PROBE_SIZE ? 0 : size));
        if (!length)
            continue;
        CHECK(packet[6] == 0x40 && sum_of(packet + 20, length - 20, 0) == 0xffff);
        memcpy(back, packet, length);
        memcpy(back + 12, packet + 16, 4);
        memcpy(back + 16, packet + 12, 4);
        CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_NONE); // still a question
        back[20] = 0;
        CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_PING && probe_answer(&other, back, length, &size_back) == PROBE_NONE);
        back[6] |= 0x20;
        CHECK(probe_answer(&probe, back, length, &size_back) == PROBE_PING && size_back == size); // a piece of it
    }
    // "Too long", with the beginning of ours inside.
    length = probe_ping(&probe, packet, server, 1400, 1);
    memset(back, 0, sizeof(back));
    back[0] = 0x45;
    back[9] = 1;
    memcpy(back + 12, server, 4);
    memcpy(back + 16, probe.from, 4);
    back[20] = 3;
    back[21] = 4;
    memcpy(back + 28, packet, 28);
    CHECK(probe_answer(&probe, back, 56, &size_back) == PROBE_REFUSED && probe_answer(&other, back, 56, &size_back) == PROBE_NONE);
    // Whatever comes, nothing is read behind its end.
    for (size_t cut = 0; cut < 56; ++cut)
        CHECK(probe_answer(&probe, back, cut, &size_back) == PROBE_NONE);
    printf("%s\n", failed ? "failed" : "ok");
    return failed != 0;
}
