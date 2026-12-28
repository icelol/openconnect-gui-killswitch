// SPDX-License-Identifier: GPL-2.0-or-later
#include "thinlog.h"
#include <stdio.h>
#include <string.h>

#define countof(array) (sizeof(array) / sizeof(*(array)))

static bool begins(const char* message, const char* with) { return !strncmp(message, with, strlen(with)); }

static bool hex(char one) { return (one >= '0' && one <= '9') || (one >= 'a' && one <= 'f') || (one >= 'A' && one <= 'F'); }

// The text, with every number as one sign (0x1B as well as 27) unless the
// numbers are the news: which message was not answered, why a packet was refused.
static uint64_t kind_of(const char* message, bool exact)
{
    uint64_t kind = 14695981039346656037ull;
    for (const char* sign = message; *sign; ++sign) {
        char one = *sign;
        if (!exact && one >= '0' && one <= '9') {
            if (one == '0' && (sign[1] == 'x' || sign[1] == 'X') && hex(sign[2]))
                for (sign += 2; hex(sign[1]); ++sign) { }
            else
                while (sign[1] >= '0' && sign[1] <= '9')
                    ++sign;
            one = '#';
        }
        kind = (kind ^ (uint8_t)one) * 1099511628211ull;
    }
    return kind;
}

// Whether the log of this loss has such a line already; it does from now on.
// With all places taken a line counts as new: better too much than a gap.
static bool told_before(thinlog_t* log, uint64_t kind)
{
    for (uint32_t i = 0; i < log->kinds_count; ++i)
        if (log->kinds[i] == kind)
            return true;
    if (log->kinds_count < countof(log->kinds))
        log->kinds[log->kinds_count++] = kind;
    return false;
}

bool thinlog_refusal(const char* message)
{
    // The last of them is how the Windows socket of the library says it.
    return strstr(message, "error writing to socket") || strstr(message, "could not be bound") || strstr(message, "sending packet failed");
}

// Five of every reason, in a loss and in a session; after ten minutes without
// any, anew: a session may be up for days.
static thin_t refused(thinlog_t* log, const char* message, int64_t milliseconds)
{
    enum { LINES = 5, QUIET = 10 * 60 * 1000 };
    if (milliseconds - log->refused_at > QUIET) {
        memset(log->refused, 0, sizeof(log->refused));
        log->refused_more = 0;
    }
    log->refused_at = milliseconds;
    const uint64_t kind = kind_of(message, true) | 1; // never the sign of an empty place
    for (size_t i = 0; i < countof(log->refused); ++i) {
        if (!log->refused[i].kind)
            log->refused[i].kind = kind;
        if (log->refused[i].kind == kind)
            return ++log->refused[i].count > LINES ? THIN_DROP : THIN_WRITE;
    }
    return ++log->refused_more > LINES ? THIN_DROP : THIN_WRITE;
}

// How an attempt ended.
enum { NOBODY, ANSWERED, UNSENT };

static bool among(const uint64_t ways[4], uint64_t way)
{
    for (int i = 0; i < 4; ++i)
        if (ways[i] == way)
            return true;
    return false;
}

thin_t thinlog_line(thinlog_t* log, bool lost, bool established, bool net, const char* message, int64_t milliseconds, char* own, size_t size)
{
    if (net && thinlog_refusal(message)) {
        if (lost)
            ++log->unsent;
        return refused(log, message, milliseconds);
    }
    if (!lost)
        return THIN_WRITE;
    if (begins(message, "peer not responding, trying again")) {
        // An attempt is over. The first is in the log as the library tells it.
        static const char* const said[] = { "nobody answered", "the server answered and fell silent", "the system took none of its packets" };
        const int ended = log->got ? ANSWERED : log->unsent && log->unsent >= log->sent ? UNSENT : NOBODY;
        const bool otherwise = ended != log->ended;
        const uint32_t rounds = ++log->rounds;
        log->answered += ended == ANSWERED;
        if (log->got > log->most)
            log->most = log->got;
        memcpy(log->ways_before, log->ways, sizeof(log->ways));
        memset(log->ways, 0, sizeof(log->ways));
        log->got = log->sent = log->unsent = 0;
        log->ended = ended;
        log->telling = false;
        if (rounds == 1)
            return THIN_WRITE;
        if (rounds > 5 && rounds % 10 && !otherwise) {
            ++log->unsaid;
            return THIN_DROP;
        }
        snprintf(own, size, "still not connected: attempt %u is over, %s; the next one begins", (unsigned)rounds, said[ended]);
        return THIN_OWN;
    }
    const bool sent = net && begins(message, "sending packet: "), received = net && begins(message, "received packet: ");
    const bool known = told_before(log, kind_of(message, begins(message, "retransmit ")));
    // Further than any attempt before: from here on in full. A return to where
    // one of them got already is told by the line about the attempt alone.
    if (received && ++log->got > log->most && log->rounds)
        log->telling = true;
    if (sent) {
        // Without the size: from where to where. An attempt may send from two
        // ports (500, then 4500); news is a way the attempt before did not use.
        const char* end = strstr(message, " (");
        char text[160];
        snprintf(text, sizeof(text), "%.*s", end ? (int)(end - message) : (int)strlen(message), message);
        const uint64_t way = kind_of(text, true) | 1;
        const bool used = among(log->ways, way), news = !used && !among(log->ways_before, way);
        ++log->sent;
        for (int i = 0; i < 4 && !used; ++i)
            if (!log->ways[i]) {
                log->ways[i] = way;
                break;
            }
        if (news)
            return THIN_WRITE;
    }
    return !log->rounds || established || log->telling || !known ? THIN_WRITE : THIN_DROP;
}

bool thinlog_chapter(thinlog_t* log, const char* then, char* summary, size_t size)
{
    const bool some = log->rounds > 1;
    if (some)
        snprintf(summary, size, "%s after %u attempts without a connection, the server answered in %u of them; the log has the first in full, "
            "of the others what was new, and not a line of %u", then, (unsigned)log->rounds, (unsigned)log->answered, (unsigned)log->unsaid);
    memset(log, 0, sizeof(*log));
    return some;
}
