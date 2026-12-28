// SPDX-License-Identifier: GPL-2.0-or-later
// Finds out, before anything else, where the gateway speaks IKEv2.
//
// The question is an IKE message of a version that does not exist. A gateway
// answers "I speak 2.0" (RFC 7296, 2.5: INVALID_MAJOR_VERSION) and forgets it at
// once. A real first message would leave a half-open connection behind on every
// address and port that is not used in the end, and gateways count those.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

enum { GATEWAY_ADDRESSES = 8, GATEWAY_PORTS = 2, GATEWAY_QUESTION = 32 };

typedef struct {
    uint8_t addresses[GATEWAY_ADDRESSES][4]; // in the order of preference
    int count;
    int found;     // index of the address that answered
    uint16_t port; // and its port: 4500 or 500
} gateway_t;

// Asks all of them at the same time. False when nobody answered in time; that
// does not prove much: an answer is only recommended by the standard.
bool gateway_find(gateway_t* gateway, int milliseconds);

// The message for a port and the check of an answer, for the tests.
size_t gateway_question(uint8_t question[GATEWAY_QUESTION], const uint8_t cookie[8], uint16_t port);
bool gateway_answered(const uint8_t* packet, size_t length, const uint8_t cookie[8]);
