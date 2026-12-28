// SPDX-License-Identifier: GPL-2.0-or-later
// The log while nobody connects.
//
// After a loss the login is tried again for as long as it takes, a dozen lines
// or more every 22 seconds: a megabyte in a few hours, and what was before the
// loss is gone from the log of the service. So the first attempt is written in
// full, and of the next ones only what is news:
// - a line the log of this loss does not have yet (lines that differ in their
//   numbers alone are one line);
// - where a packet of ours leaves from and goes to, when the attempt before
//   did not send that way;
// - an attempt from the packet on with which it gets further than every one
//   before it: the first answer, the first answer to the login;
// - one line of the engine's own for the attempts 2 to 5, for every tenth, and
//   whenever an attempt ends otherwise than the one before: answered, not
//   answered, or not even sent because the system took none of its packets.
// What a session that is still up says meanwhile is always written.
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint32_t rounds;   // attempts that are over, since the loss
    uint32_t unsaid;   // those of them that the log has no line of
    uint32_t answered; // those of them in which a packet came in
    uint32_t got;      // packets that came in during this attempt,
    uint32_t most;     // and the most that came in during any before it
    uint32_t sent;     // packets of this attempt, and
    uint32_t unsent;   // those of them that the system refused
    int ended;         // how the attempt before ended (thinlog.c)
    bool telling;      // this attempt is written in full from here on
    uint64_t ways[4];  // from and to of the packets of this attempt,
    uint64_t ways_before[4]; // and of the one before it
    uint64_t kinds[128];
    uint32_t kinds_count;
    // What the system refused, by its reason: five lines of each.
    struct {
        uint64_t kind;
        uint32_t count;
    } refused[8];
    uint32_t refused_more; // with more reasons than places: all others together
    int64_t refused_at;
} thinlog_t;

typedef enum { THIN_WRITE, THIN_DROP, THIN_OWN } thin_t;

// Whether the line says that the system did not take a packet of ours.
bool thinlog_refusal(const char* message);

// What becomes of a line of the library. "lost": a session is being made again
// after a loss. "established": the line is of a session that is up. "net": of
// the group of the network. THIN_OWN: "own" is written in its place.
thin_t thinlog_line(thinlog_t* log, bool lost, bool established, bool net, const char* message, int64_t milliseconds, char* own, size_t size);

// Something else begins: "connected", "lost", "the end". True when there were
// attempts to sum up, in "summary".
bool thinlog_chapter(thinlog_t* log, const char* then, char* summary, size_t size);
