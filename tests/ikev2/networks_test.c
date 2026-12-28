// SPDX-License-Identifier: GPL-2.0-or-later
#include "networks.h"
#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(condition) \
    do { if (!(condition)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #condition); ++failures; } } while (0)

typedef struct { uint8_t b[4]; } ip;

static bool add(networks_t* list, ip from, ip to)
{
    const char* why;
    return networks_add_range(list, 4, from.b, to.b, &why);
}

static bool is(const networks_t* list, const char* expected)
{
    char all[4096] = "";
    for (size_t i = 0; i < list->count; ++i) {
        char text[NETWORK_TEXT];
        network_text(&list->items[i], text);
        strcat(strcat(all, i ? " " : ""), text);
    }
    if (strcmp(all, expected))
        printf("  got  %s\n  want %s\n", all, expected);
    return !strcmp(all, expected);
}

int main(void)
{
    networks_t list = { 0 }, routes = { 0 };

    CHECK(add(&list, (ip){ { 192, 0, 2, 0 } }, (ip){ { 192, 0, 2, 255 } }) && is(&list, "192.0.2.0/24"));
    CHECK(add(&list, (ip){ { 198, 51, 100, 7 } }, (ip){ { 198, 51, 100, 7 } }) && is(&list, "192.0.2.0/24 198.51.100.7/32"));
    networks_clear(&list);

    // A range that is not a prefix is split exactly, with nothing around it.
    CHECK(add(&list, (ip){ { 192, 0, 2, 10 } }, (ip){ { 192, 0, 2, 20 } }));
    CHECK(is(&list, "192.0.2.10/31 192.0.2.12/30 192.0.2.16/30 192.0.2.20/32"));
    CHECK(!networks_include(&list, 4, (const uint8_t[]){ 192, 0, 2, 9 }) && networks_include(&list, 4, (const uint8_t[]){ 192, 0, 2, 15 })
        && !networks_include(&list, 4, (const uint8_t[]){ 192, 0, 2, 21 }));
    networks_clear(&list);

    // The whole address space is a full tunnel and leaves the default route alone.
    CHECK(add(&list, (ip){ { 0 } }, (ip){ { 255, 255, 255, 255 } }) && is(&list, "0.0.0.0/0") && networks_cover_all(&list, 4));
    CHECK(networks_to_routes(&list, &routes, false) && is(&routes, "0.0.0.0/1 128.0.0.0/1"));
    networks_clear(&list);
    // So do two halves; almost everything does not.
    CHECK(networks_append(&list, &(network_t){ 4, 1, { 128 } }) && networks_append(&list, &(network_t){ 4, 1, { 0 } }));
    CHECK(networks_cover_all(&list, 4) && networks_to_routes(&list, &routes, false) && is(&routes, "0.0.0.0/1 128.0.0.0/1"));
    networks_clear(&list);
    CHECK(networks_append(&list, &(network_t){ 4, 1, { 0 } }) && !networks_cover_all(&list, 4) && !networks_cover_all(&list, 6));
    networks_clear(&list);

    // Where the system finds its own default route at the address zero (macOS),
    // nothing of ours begins there: everything, without the first 256th.
    const char* above = "1.0.0.0/8 2.0.0.0/7 4.0.0.0/6 8.0.0.0/5 16.0.0.0/4 32.0.0.0/3 64.0.0.0/2 128.0.0.0/1";
    CHECK(add(&list, (ip){ { 0 } }, (ip){ { 255, 255, 255, 255 } }) && networks_to_routes(&list, &routes, true) && is(&routes, above));
    networks_clear(&list);
    CHECK(networks_append(&list, &(network_t){ 4, 1, { 128 } }) && networks_append(&list, &(network_t){ 4, 1, { 0 } }));
    CHECK(networks_to_routes(&list, &routes, true) && is(&routes, above));
    networks_clear(&list);
    // A part of it that begins there loses the same, and no more.
    CHECK(networks_append(&list, &(network_t){ 4, 6, { 0 } }) && networks_append(&list, &(network_t){ 4, 24, { 192, 0, 2 } }));
    CHECK(networks_to_routes(&list, &routes, true) && is(&routes, "1.0.0.0/8 2.0.0.0/7 192.0.2.0/24"));
    CHECK(networks_to_routes(&list, &routes, false) && is(&routes, "0.0.0.0/6 192.0.2.0/24"));
    networks_clear(&list);
    // Nothing is left of what lies inside that first part; the others are not touched.
    CHECK(networks_append(&list, &(network_t){ 4, 8, { 0 } }) && networks_append(&list, &(network_t){ 4, 8, { 10 } }));
    CHECK(networks_to_routes(&list, &routes, true) && is(&routes, "10.0.0.0/8"));
    networks_clear(&list);
    for (size_t i = 0; i < routes.count; ++i)
        CHECK(routes.items[i].address[0] != 0);

    // Refused, and the list stays as it was.
    CHECK(add(&list, (ip){ { 192, 0, 2, 0 } }, (ip){ { 192, 0, 2, 255 } }));
    CHECK(!add(&list, (ip){ { 192, 0, 2, 9 } }, (ip){ { 192, 0, 2, 8 } }));
    CHECK(!add(&list, (ip){ { 127, 0, 0, 1 } }, (ip){ { 127, 0, 0, 1 } }));
    CHECK(!add(&list, (ip){ { 169, 254, 1, 0 } }, (ip){ { 169, 254, 1, 255 } }));
    CHECK(!add(&list, (ip){ { 224, 0, 0, 0 } }, (ip){ { 239, 255, 255, 255 } }));
    CHECK(!add(&list, (ip){ { 0, 0, 0, 0 } }, (ip){ { 0, 0, 0, 0 } }));
    CHECK(is(&list, "192.0.2.0/24"));

    // "Everything but 10.0.0.0/8" is a legitimate list. Its wide networks hold
    // loopback and link-local; the system's own routes there are more specific.
    networks_t wide = { 0 };
    CHECK(add(&wide, (ip){ { 0 } }, (ip){ { 9, 255, 255, 255 } }) && add(&wide, (ip){ { 11 } }, (ip){ { 255, 255, 255, 255 } }));
    CHECK(!networks_cover_all(&wide, 4) && networks_include(&wide, 4, (const uint8_t[]){ 192, 0, 2, 1 })
        && !networks_include(&wide, 4, (const uint8_t[]){ 10, 1, 2, 3 }));
    networks_clear(&wide);

    // Duplicates and networks inside networks.
    CHECK(add(&list, (ip){ { 192, 0, 2, 0 } }, (ip){ { 192, 0, 2, 255 } }) && add(&list, (ip){ { 192, 0, 2, 64 } }, (ip){ { 192, 0, 2, 127 } })
        && add(&list, (ip){ { 10, 0, 0, 0 } }, (ip){ { 10, 255, 255, 255 } }));
    networks_normalize(&list);
    CHECK(is(&list, "10.0.0.0/8 192.0.2.0/24"));
    CHECK(networks_contains(&list, &(network_t){ 4, 8, { 10 } }) && !networks_contains(&list, &(network_t){ 4, 16, { 10 } }));
    networks_clear(&list);

    // The limit holds for one range and for many.
    bool added = true;
    for (int i = 0; i < NETWORKS_LIMIT && added; ++i)
        added = add(&list, (ip){ { 10, (uint8_t)(i >> 7), (uint8_t)(i << 1), 0 } }, (ip){ { 10, (uint8_t)(i >> 7), (uint8_t)(i << 1), 0 } });
    CHECK(added && list.count == NETWORKS_LIMIT && !add(&list, (ip){ { 11, 0, 0, 0 } }, (ip){ { 11, 0, 0, 0 } }));
    networks_clear(&list);

    // IPv6 works the same way.
    const char* why;
    const uint8_t from[16] = { 0x20, 0x01, 0x0d, 0xb8 }, to[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 1, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255 };
    CHECK(networks_add_range(&list, 6, from, to, &why) && is(&list, "2001:db8:0:0:0:0:0:0/47"));
    const uint8_t zero[16] = { 0 };
    uint8_t ones[16];
    memset(ones, 255, sizeof(ones));
    CHECK(networks_add_range(&list, 6, zero, ones, &why) && networks_cover_all(&list, 6) && !networks_cover_all(&list, 4));
    CHECK(networks_to_routes(&list, &routes, false) && is(&routes, "0:0:0:0:0:0:0:0/1 8000:0:0:0:0:0:0:0/1"));
    CHECK(!networks_add_range(&list, 6, (const uint8_t[16]){ 0xfe, 0x80 }, (const uint8_t[16]){ 0xfe, 0x80 }, &why));
    networks_clear(&list);
    networks_clear(&routes);
    puts(failures ? "networks: FAILED" : "networks: ok");
    return failures != 0;
}
