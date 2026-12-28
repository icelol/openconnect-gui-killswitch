// SPDX-License-Identifier: GPL-2.0-or-later
// An IKEv2 session in a process of its own: strongSwan's libcharon for IKE,
// libipsec for ESP in user space, platform.h for the tunnel. main.c speaks for it
// with the service; everything here reports through engine_event().
#pragma once
#include "gateway.h"
#include <stdbool.h>
#include <stdio.h>

enum { ENGINE_TEXT = 256, ENGINE_PATH = 1024, ENGINE_SECRET = 512 };

typedef struct {
    gateway_t gateway;                 // where the server is
    char host[ENGINE_TEXT];            // the name its certificate must be issued for
    char identity[ENGINE_TEXT];        // what the server calls itself, if that is another name; normally empty
    char user[ENGINE_TEXT];
    char authorities[ENGINE_PATH];     // file with the certificates of trusted authorities
    int dpd;                           // seconds of silence before the gateway is asked
    int mtu;
    int log_level;
    int hold;                          // seconds the gateway is kept waiting for the password
    int tries;                         // how often a message is repeated before the connection counts as lost
    int answer;                        // seconds the gateway has to answer after a change of the network
    int prove;                         // seconds the data has to get through after that; 0: not looked at
    int alone;                         // seconds of packets without any answer before that is asked again
    bool mtu_fixed;                    // the size of packets was chosen by a person
    int cut;                           // tests: as if the system had no way to the gateway, 1: once the tunnel is there, 2: once it is lost
    char first[ENGINE_TEXT];           // tests: ask only for this network at first, for all of them on a rekey
} engine_settings_t;

// How the session goes on. A question for the password is asked only after the
// certificate of the gateway was checked.
typedef enum {
    STAGE_IDLE,      // waits for a password, with no connection
    STAGE_HANDSHAKE, // the gateway has been called
    STAGE_ASKING,    // the gateway waits for the password too
    STAGE_LOGIN,     // it was sent
    STAGE_UP,
    STAGE_LOST,      // the connection is gone and is being made again
    STAGE_OVER,
} engine_stage_t;

// The password, for this session and for every new login it needs later. Kept
// until engine_stop(). The first form is for the time before engine_start().
void engine_early_password(const char* password);
void engine_password(const char* password);
bool engine_start(const engine_settings_t* settings);
void engine_connect(void);
// Call at least every 100 ms: looks at what has become of the session and of
// its time limits. The return value is the stage.
engine_stage_t engine_tick(int milliseconds);
// Why the session is over: one of the codes in Ikev2Session.cpp.
const char* engine_code(void);
void engine_wake(void);
void engine_status(void);
// The way to the gateway past the tunnel, if there is one now, and whether the
// gateway has said anything since the connection was lost.
void engine_way(void);
void engine_rekey(bool ike);
// The network has changed, or the firewall: do not wait for the time limits.
void engine_reconnect(void);
// Says goodbye to the gateway and takes back every change to the computer. The
// process has to end after this.
void engine_stop(void);

// Where events go: one JSON object a line. Set it before anything else.
extern FILE* engine_events;
void engine_event(const char* name, const char* format, ...);
