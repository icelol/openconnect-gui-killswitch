// SPDX-License-Identifier: GPL-2.0-or-later
// Whether a certificate was issued for the server a person wanted to reach.
// strongSwan compares a name with the identity the gateway claims, and takes
// "*.example.com" in a certificate for a name like any other. Everybody else
// means "one label, whatever it is" (RFC 6125, 6.4.3), and so does OpenConnect.
#pragma once
#include <stdbool.h>
#include <stddef.h>

// "name" is a dNSName of the certificate, not terminated by a zero.
bool name_covers(const char* name, size_t length, const char* host);
// Letters, digits, dots, hyphens and underscores; no empty label.
bool name_usable(const char* name, size_t length);
