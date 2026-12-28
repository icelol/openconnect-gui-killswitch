// SPDX-License-Identifier: GPL-2.0-or-later
// Networks a gateway hands out as IKEv2 traffic selectors, as routes.
//
// A traffic selector is a range of addresses, not a prefix, and it arrives from
// the network. This file turns ranges into prefixes, refuses what must never
// become a route, and says which routes to add and which to take away when the
// list changes. No IKE library and no system calls here: networks_test.c runs
// anywhere.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

// More than any split list in use. A gateway that sends more is refused as a
// whole: a partly installed list would let some traffic leave outside the VPN.
enum { NETWORKS_LIMIT = 2048, NETWORK_TEXT = 64 };

typedef struct {
    uint8_t family; // 4 or 6
    uint8_t length; // prefix length
    uint8_t address[16];
} network_t;

typedef struct {
    network_t* items;
    size_t count, capacity;
} networks_t;

void networks_clear(networks_t* list);
// Adds the prefixes that cover exactly [from, to]. On a refusal the list is
// unchanged and *why is a constant English text.
bool networks_add_range(networks_t* list, uint8_t family, const uint8_t* from, const uint8_t* to, const char** why);
// Sorts, drops duplicates and networks inside other networks.
void networks_normalize(networks_t* list);
// The whole address space of the family is covered: a full tunnel.
bool networks_cover_all(const networks_t* list, uint8_t family);
// What to route: the list itself, or two halves instead of one default route,
// so that the default route of the computer stays in place and untouched.
//
// "spare_zero": no route may begin at the address zero. macOS finds its own
// default route by looking up that address, whatever the mask of what it finds:
// a route 0.0.0.0/1 of ours takes the place of the real one, and everything that
// is bound to a connection of the computer, the way to the VPN server included,
// has no route any more. Then the first of 256 parts is left out, which is no
// address anybody can be reached at: seven routes and a half instead of two.
bool networks_to_routes(const networks_t* list, networks_t* routes, bool spare_zero);
bool networks_contains(const networks_t* list, const network_t* item);
// Whether an address lies in one of the networks.
bool networks_include(const networks_t* list, uint8_t family, const uint8_t* address);
void network_text(const network_t* item, char text[NETWORK_TEXT]);
bool networks_append(networks_t* list, const network_t* item);
