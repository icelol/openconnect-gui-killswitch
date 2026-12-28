// SPDX-License-Identifier: GPL-2.0-or-later
// ocgui-ikev2: one IKEv2 session for the network service, which starts it and
// speaks to it over standard input and output (src/Ikev2Session.cpp).
//
// Input, one command a line. First the settings, then "connect":
//   address 192.0.2.10       of the gateway; several, the preferred one first
//   host vpn.example.com     the name its certificate must be issued for
//   identity gw.example.com  what the gateway calls itself, if not that
//   user alice
//   authorities <file>       trusted authorities, PEM
//   dpd 30, mtu 1400, log 1, port 4500, hold 20, tries 4 (engine.h)
// and at any time: password <text>, reconnect, status, stop. The name and the
// password come this way because arguments of a process can be read by others.
// The end of the input means that the service is gone: the session ends.
//
// Output: events, one JSON object a line. The log goes to standard error.
//
// ocgui-ikev2 --clean takes back what a killed process could not.
#include "crypto.h"
#include "engine.h"
#include "platform.h"
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum { LINE = 1200, QUEUE = 32 };

static char queue[QUEUE][LINE];
static int queued;
static bool closed;
static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed = PTHREAD_COND_INITIALIZER;

static void* read_commands(void* unused)
{
    char line[LINE];
    (void)unused;
    while (fgets(line, sizeof(line), stdin)) {
        const size_t length = strcspn(line, "\r\n");
        const bool whole = line[length] != 0;
        line[length] = 0;
        // A line that does not fit is no command of ours.
        if (!whole)
            for (int c; (c = getchar()) != '\n' && c != EOF;) { }
        else {
            pthread_mutex_lock(&lock);
            while (queued == QUEUE)
                pthread_cond_wait(&changed, &lock);
            memcpy(queue[queued++], line, length + 1);
            pthread_cond_broadcast(&changed);
            pthread_mutex_unlock(&lock);
            engine_wake();
        }
        memset(line, 0, sizeof(line));
    }
    pthread_mutex_lock(&lock);
    closed = true;
    pthread_cond_broadcast(&changed);
    pthread_mutex_unlock(&lock);
    engine_wake();
    return NULL;
}

// The next command; "stop" after the end of the input.
static bool next_command(char line[LINE], bool wait)
{
    pthread_mutex_lock(&lock);
    while (wait && !queued && !closed)
        pthread_cond_wait(&changed, &lock);
    const bool there = queued > 0;
    if (there) {
        memcpy(line, queue[0], LINE);
        memmove(queue[0], queue[1], (size_t)(--queued) * LINE);
        memset(queue[queued], 0, LINE);
        pthread_cond_broadcast(&changed);
    } else if (closed) {
        strcpy(line, "stop");
    }
    const bool result = there || closed;
    pthread_mutex_unlock(&lock);
    return result;
}

static const char* value_of(const char* line, const char* name)
{
    const size_t length = strlen(name);
    return !strncmp(line, name, length) && line[length] == ' ' ? line + length + 1 : NULL;
}

static bool number(const char* text, int low, int high, int* value)
{
    char* end;
    const long parsed = strtol(text, &end, 10);
    if (!*text || *end || parsed < low || parsed > high)
        return false;
    *value = (int)parsed;
    return true;
}

static bool address(const char* text, uint8_t result[4])
{
    unsigned a, b, c, d;
    char more;
    if (sscanf(text, "%3u.%3u.%3u.%3u%c", &a, &b, &c, &d, &more) != 4 || a > 255 || b > 255 || c > 255 || d > 255)
        return false;
    result[0] = (uint8_t)a; result[1] = (uint8_t)b; result[2] = (uint8_t)c; result[3] = (uint8_t)d;
    return true;
}

static bool copy(char* to, size_t size, const char* text)
{
    if (!*text || strlen(text) >= size)
        return false;
    strcpy(to, text);
    return true;
}

// True while the settings go on, false with *good set at "connect" or an error.
static bool setting(engine_settings_t* s, const char* line, bool* good, const char** wrong)
{
    const char* value;
    int port;
    *good = true;
    if (!strcmp(line, "connect")) {
        *wrong = "";
        *good = s->gateway.count && *s->host && *s->user && *s->authorities;
        return false;
    }
    if ((value = value_of(line, "address")))
        *good = s->gateway.count < GATEWAY_ADDRESSES && address(value, s->gateway.addresses[s->gateway.count]) && ++s->gateway.count;
    else if ((value = value_of(line, "host")))
        *good = copy(s->host, sizeof(s->host), value);
    else if ((value = value_of(line, "identity")))
        *good = copy(s->identity, sizeof(s->identity), value);
    else if ((value = value_of(line, "user")))
        *good = copy(s->user, sizeof(s->user), value);
    else if ((value = value_of(line, "authorities")))
        *good = copy(s->authorities, sizeof(s->authorities), value);
    else if ((value = value_of(line, "first")))
        *good = copy(s->first, sizeof(s->first), value);
    else if ((value = value_of(line, "dpd")))
        *good = number(value, 1, 3600, &s->dpd);
    else if ((value = value_of(line, "hold")))
        *good = number(value, 1, 60, &s->hold);
    else if ((value = value_of(line, "tries")))
        *good = number(value, 0, 10, &s->tries);
    else if ((value = value_of(line, "answer")))
        *good = number(value, 1, 60, &s->answer);
    else if ((value = value_of(line, "cut")))
        *good = number(value, 0, 2, &s->cut);
    else if ((value = value_of(line, "prove")))
        *good = number(value, 0, 60, &s->prove);
    else if ((value = value_of(line, "alone")))
        *good = number(value, 1, 600, &s->alone);
    else if ((value = value_of(line, "mtu")))
        *good = s->mtu_fixed = number(value, 576, 1500, &s->mtu);
    else if ((value = value_of(line, "log")))
        *good = number(value, -1, 4, &s->log_level);
    else if ((value = value_of(line, "port")) && (*good = number(value, 1, 65535, &port)))
        s->gateway.port = (uint16_t)port;
    else if (!value)
        *good = false;
    *wrong = line;
    return *good;
}

static int finish(const char* code)
{
    engine_event("ended", "\"code\":\"%s\"", code);
    fflush(engine_events);
    _Exit(1);
}

int main(int argc, char** argv)
{
    static engine_settings_t settings = { .dpd = 30, .mtu = 1400, .log_level = 1, .hold = 20, .tries = 4, .answer = 8, .prove = 6, .alone = 12 };
    char line[LINE];
    pthread_t reader;
    const char* wrong;
    bool good;

    // The library may write to standard output. That one is for events alone.
    fflush(stdout);
    engine_events = fdopen(dup(1), "w");
    dup2(2, 1);
    setvbuf(stdout, NULL, _IONBF, 0);
    setvbuf(stderr, NULL, _IONBF, 0); // the end of the log matters most when a process is killed
    const bool clean = argc > 1 && !strcmp(argv[1], "--clean");
    if (clean)
        platform_limit(10000); // nobody waits for it, so it has to look after itself
    if (!engine_events || !platform_start())
        return 2;
    if (clean) {
        // Whoever is at work has cleaned up already. "--left": the one that was
        // hangs and cannot be ended, and holds the lock as long as it does.
        if ((argc == 3 && !strcmp(argv[2], "--left")) || platform_alone(0))
            platform_clean();
        return 0;
    }
    if (argc != 1)
        return 2;
    pthread_create(&reader, NULL, read_commands, NULL);
    do {
        if (!next_command(line, true) || !strcmp(line, "stop"))
            return 0;
        // May come early, when it is known already.
        if (value_of(line, "password"))
            engine_early_password(value_of(line, "password"));
        else if (!setting(&settings, line, &good, &wrong))
            break;
    } while (true);
    if (!good) {
        fprintf(stderr, "refused setting: %.40s\n", wrong);
        return finish("bad-settings");
    }
    if (!crypto_confine())
        return finish("no-crypto");
    // Where the gateway speaks IKEv2. If nobody answers the question the first
    // address is called all the same: the answer is optional.
    const bool found = settings.gateway.port || gateway_find(&settings.gateway, 1500);
    if (!found)
        settings.gateway.port = 4500;
    const uint8_t* a = settings.gateway.addresses[settings.gateway.found];
    engine_event("gateway", "\"address\":\"%u.%u.%u.%u\",\"port\":%u,\"answered\":%s", a[0], a[1], a[2], a[3], settings.gateway.port,
        found ? "true" : "false");
    if (!platform_alone(4000))
        fprintf(stderr, "the engine before this one does not end; going on without waiting for it\n");
    platform_clean();

    engine_stage_t stage = STAGE_OVER;
    bool stop = false;
    if (engine_start(&settings)) {
        engine_connect();
        do {
            while (!stop && next_command(line, false)) {
                const char* password = value_of(line, "password");
                if (password) engine_password(password);
                else if (!strcmp(line, "stop")) stop = true;
                else if (!strcmp(line, "reconnect")) engine_reconnect();
                else if (!strcmp(line, "status")) engine_status();
                else if (!strcmp(line, "way")) engine_way();
                else if (!strcmp(line, "rekey")) engine_rekey(false);
                else if (!strcmp(line, "rekey-ike")) engine_rekey(true);
                memset(line, 0, sizeof(line));
            }
            stage = engine_tick(100);
        } while (!stop && stage != STAGE_OVER);
    }
    if (!stop)
        engine_event("ended", "\"code\":\"%s\"", engine_code());
    engine_stop();
    engine_event("stopped", "");
    fflush(engine_events);
    _Exit(stop ? 0 : 1); // the command reader may still wait for input
}
