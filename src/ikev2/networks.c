// SPDX-License-Identifier: GPL-2.0-or-later
#include "networks.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int bytes(uint8_t family) { return family == 4 ? 4 : 16; }

void networks_clear(networks_t* list)
{
    free(list->items);
    memset(list, 0, sizeof(*list));
}

bool networks_append(networks_t* list, const network_t* item)
{
    if (list->count == list->capacity) {
        const size_t capacity = list->capacity ? list->capacity * 2 : 16;
        network_t* items = realloc(list->items, capacity * sizeof(*items));
        if (!items)
            return false;
        list->items = items;
        list->capacity = capacity;
    }
    list->items[list->count++] = *item;
    return true;
}

static bool bit(const uint8_t* address, int index) { return address[index / 8] & (0x80 >> (index % 8)); }

// Whether the first "length" bits are the same.
static bool same_prefix(const uint8_t* a, const uint8_t* b, int length)
{
    if (memcmp(a, b, (size_t)(length / 8)))
        return false;
    const int rest = length % 8;
    return !rest || !((a[length / 8] ^ b[length / 8]) & (0xff << (8 - rest)));
}

static bool inside(const network_t* inner, const network_t* outer)
{
    return inner->family == outer->family && inner->length >= outer->length
        && same_prefix(inner->address, outer->address, outer->length);
}

// The last address of the prefix that starts at "address".
static void last_address(const uint8_t* address, int length, int size, uint8_t* last)
{
    memcpy(last, address, (size_t)size);
    for (int i = length; i < size * 8; ++i)
        last[i / 8] |= (uint8_t)(0x80 >> (i % 8));
}

// Adds one; false when the address was the last one of the family.
static bool next_address(uint8_t* address, int size)
{
    for (int i = size - 1; i >= 0; --i)
        if (++address[i])
            return true;
    return false;
}

// Networks that belong to the computer itself or to its link. A gateway that
// names one, or a part of one, is broken or hostile. A wider network that merely
// contains one (0.0.0.0/0, or a half of it) is fine: the system keeps its own,
// more specific routes for these.
static const network_t reserved[] = {
    { 4, 8, { 0 } },               // "this network"
    { 4, 8, { 127 } },             // loopback
    { 4, 16, { 169, 254 } },       // link-local
    { 4, 3, { 224 } },             // multicast, reserved, broadcast
    { 6, 127, { 0 } },             // unspecified and loopback
    { 6, 96, { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff } }, // IPv4-mapped
    { 6, 10, { 0xfe, 0x80 } },     // link-local
    { 6, 8, { 0xff } },            // multicast
};

bool networks_add_range(networks_t* list, uint8_t family, const uint8_t* from, const uint8_t* to, const char** why)
{
    const char* ignored;
    if (!why)
        why = &ignored;
    *why = "";
    if (family != 4 && family != 6) {
        *why = "unknown address family";
        return false;
    }
    const int size = bytes(family), bits = size * 8;
    if (memcmp(from, to, (size_t)size) > 0) {
        *why = "a range that ends before it starts";
        return false;
    }
    const size_t before = list->count;
    uint8_t current[16] = { 0 };
    memcpy(current, from, (size_t)size);
    for (;;) {
        // The largest prefix that starts here and does not pass the end.
        int length = bits;
        while (length > 0 && !bit(current, length - 1)) {
            uint8_t last[16];
            last_address(current, length - 1, size, last);
            if (memcmp(last, to, (size_t)size) > 0)
                break;
            --length;
        }
        network_t item = { .family = family, .length = (uint8_t)length };
        memcpy(item.address, current, (size_t)size);
        for (size_t i = 0; i < sizeof(reserved) / sizeof(*reserved); ++i)
            if (inside(&item, &reserved[i])) {
                *why = "a network of the computer itself (loopback, link-local or multicast)";
                list->count = before;
                return false;
            }
        if (list->count >= NETWORKS_LIMIT) {
            *why = "too many networks";
            list->count = before;
            return false;
        }
        if (!networks_append(list, &item)) {
            *why = "out of memory";
            list->count = before;
            return false;
        }
        uint8_t last[16];
        last_address(current, length, size, last);
        if (!memcmp(last, to, (size_t)size))
            return true;
        memcpy(current, last, (size_t)size);
        if (!next_address(current, size))
            return true;
    }
}

static int compare(const void* a, const void* b)
{
    const network_t *x = a, *y = b;
    if (x->family != y->family)
        return x->family < y->family ? -1 : 1;
    const int order = memcmp(x->address, y->address, 16);
    return order ? order : (int)x->length - (int)y->length;
}

void networks_normalize(networks_t* list)
{
    if (!list->count)
        return;
    qsort(list->items, list->count, sizeof(*list->items), compare);
    size_t kept = 1;
    for (size_t i = 1; i < list->count; ++i)
        // Sorted: whatever contains this one is the last one kept.
        if (!inside(&list->items[i], &list->items[kept - 1]))
            list->items[kept++] = list->items[i];
    list->count = kept;
}

bool networks_cover_all(const networks_t* list, uint8_t family)
{
    // 0/0, or neighbours that add up to it: walk the sorted, disjoint list.
    networks_t copy = { 0 };
    for (size_t i = 0; i < list->count; ++i)
        if (list->items[i].family == family && !networks_append(&copy, &list->items[i])) {
            networks_clear(&copy);
            return false;
        }
    networks_normalize(&copy);
    const int size = bytes(family);
    uint8_t expected[16] = { 0 };
    bool all = false;
    for (size_t i = 0; i < copy.count; ++i) {
        if (memcmp(copy.items[i].address, expected, (size_t)size))
            break;
        last_address(expected, copy.items[i].length, size, expected);
        if (!next_address(expected, size)) {
            all = true;
            break;
        }
    }
    networks_clear(&copy);
    return all;
}

// A network that begins at the address zero, without its first 256th: what is
// left of 0/len is 128/1, 64/2 ... down to 1/8, as far as they lie inside it.
static bool append_above_zero(networks_t* routes, uint8_t family, uint8_t length)
{
    for (uint8_t part = (uint8_t)(length + 1); part <= 8; ++part) {
        const network_t piece = { family, part, { (uint8_t)(1 << (8 - part)) } };
        if (!networks_append(routes, &piece))
            return false;
    }
    return true;
}

bool networks_to_routes(const networks_t* list, networks_t* routes, bool spare_zero)
{
    static const uint8_t zero[16] = { 0 };
    networks_clear(routes);
    for (uint8_t family = 4; family <= 6; family += 2) {
        if (networks_cover_all(list, family)) {
            const network_t low = { family, 1, { 0 } }, high = { family, 1, { 0x80 } };
            if (spare_zero ? !append_above_zero(routes, family, 0) : !networks_append(routes, &low) || !networks_append(routes, &high))
                return false;
            continue;
        }
        for (size_t i = 0; i < list->count; ++i) {
            const network_t* item = &list->items[i];
            if (item->family != family)
                continue;
            const bool at_zero = spare_zero && !memcmp(item->address, zero, (size_t)bytes(family));
            if (at_zero ? !append_above_zero(routes, family, item->length) : !networks_append(routes, item))
                return false;
        }
    }
    networks_normalize(routes);
    return true;
}

bool networks_contains(const networks_t* list, const network_t* item)
{
    for (size_t i = 0; i < list->count; ++i)
        if (!compare(&list->items[i], item))
            return true;
    return false;
}

bool networks_include(const networks_t* list, uint8_t family, const uint8_t* address)
{
    for (size_t i = 0; i < list->count; ++i)
        if (list->items[i].family == family && same_prefix(address, list->items[i].address, list->items[i].length))
            return true;
    return false;
}

void network_text(const network_t* item, char text[NETWORK_TEXT])
{
    const uint8_t* a = item->address;
    if (item->family == 4) {
        snprintf(text, NETWORK_TEXT, "%u.%u.%u.%u/%u", a[0], a[1], a[2], a[3], item->length);
        return;
    }
    int used = 0;
    for (int i = 0; i < 16; i += 2)
        used += snprintf(text + used, (size_t)(NETWORK_TEXT - used), "%s%x", i ? ":" : "", (unsigned)(a[i] << 8 | a[i + 1]));
    snprintf(text + used, (size_t)(NETWORK_TEXT - used), "/%u", item->length);
}
