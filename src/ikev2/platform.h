// SPDX-License-Identifier: GPL-2.0-or-later
// The tunnel interface and the network settings of the computer. What changes
// something needs the rights of the service; asking does not.
#pragma once
#include "networks.h"

enum { PLATFORM_ERROR = 256, PLATFORM_DNS = 4, PLATFORM_DOMAINS = 32, PLATFORM_DOMAIN = 256, PLATFORM_NAME = 256 };

typedef struct {
    uint8_t address[4]; // INTERNAL_IP4_ADDRESS
    uint8_t dns[PLATFORM_DNS][4];
    int dns_count;
    // Only these names are asked for at the name servers above; none: all are.
    char domains[PLATFORM_DOMAINS][PLATFORM_DOMAIN];
    int domain_count;
    int mtu;
} tunnel_settings_t;

// A way out of this computer that does not lead through the tunnel.
typedef struct {
    uint32_t index;        // of the interface
    uint8_t source[4];     // the address of this computer there
    uint8_t next_hop[4];   // zeros: on the same link
    char name[PLATFORM_NAME];
} way_t;

bool platform_start(void); // once, before anything else
int64_t platform_clock(void); // milliseconds, never set back
bool platform_random(uint8_t* bytes, size_t length);

// The authorities this system trusts, as DER, besides the file of the program.
// "own": added to this computer, not delivered with the system.
void platform_authorities(void (*add)(const uint8_t* der, size_t length, bool own, void* context), void* context);

// The way to an address if the tunnel were not there. Asking the system itself
// is no use: with everything routed through the VPN, or with the gateway inside
// a network it hands out, it answers "through the tunnel".
bool platform_way(const uint8_t destination[4], way_t* way);
// Whether the system itself would let a socket that is bound to this interface
// (platform_send_through) reach that address: its own answer, and not ours from
// reading its table. False is what "No route to host" will be.
bool platform_reaches(const uint8_t destination[4], uint32_t index);
// See networks_to_routes().
bool platform_spares_zero(void);
// Every IPv4 address of this computer except loopback and the tunnel.
int platform_addresses(way_t* list, int capacity);
// What this socket sends leaves through that interface, whatever the routes
// say. So nothing has to be changed for the path to the gateway, and nothing is
// left of it when the process ends in any way.
bool platform_send_through(intptr_t socket, uint32_t index);
// Calls "changed", on any thread, after a change of addresses or routes that is
// not one of the tunnel.
bool platform_watch(void (*changed)(void));
void platform_unwatch(void);

// Creates the interface. It has no address and carries nothing yet.
bool platform_open(char error[PLATFORM_ERROR]);
bool platform_configure(const tunnel_settings_t* settings, char error[PLATFORM_ERROR]);
// False without an error: this very network has a route that is not ours.
bool platform_route(const network_t* network, bool add, char error[PLATFORM_ERROR]);
// Waits for a packet the system sends into the tunnel. 0 after platform_wake().
int platform_read(uint8_t* packet, int capacity);
bool platform_write(const uint8_t* packet, int length);
void platform_wake(void);
// Removes the interface, and with it its address, its name servers and any
// route left on it, and the rules for names.
void platform_close(void);
const char* platform_interface(void);
// One process at a time may touch the tunnel and what belongs to it, from here to
// its end. A clean-up that comes late must not take a new connection apart, and
// a new engine waits until the one before it has let go.
bool platform_alone(int milliseconds);
// Ends this process after that time, whatever it is waiting for.
void platform_limit(int milliseconds);
// Takes back what a process that was killed could not, and cuts off the tunnel
// of one that hangs. Not for the own tunnel.
void platform_clean(void);
