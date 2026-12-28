// SPDX-License-Identifier: GPL-2.0-or-later
// Lines as the library writes them, in the order of real attempts.
#include "thinlog.h"
#include <stdio.h>
#include <string.h>

static int failed;
#define CHECK(good) ((good) ? (void)0 : (void)(++failed, printf("line %d: %s\n", __LINE__, #good)))

static thinlog_t log;
static char own[160], written[65536];
static int64_t now;

// One line during a loss; what the log gets is added to "written".
static thin_t line(const char* message)
{
    const bool net = !strncmp(message, "sending packet", 14) || !strncmp(message, "received packet", 15) || !strncmp(message, "error writing", 13)
        || strstr(message, "could not be bound") || !strncmp(message, "sending packet failed", 21);
    const thin_t verdict = thinlog_line(&log, true, false, net, message, now, own, sizeof(own));
    if (verdict != THIN_DROP)
        snprintf(written + strlen(written), sizeof(written) - strlen(written), "%s\n", verdict == THIN_OWN ? own : message);
    return verdict;
}

static int count(const char* text)
{
    int found = 0;
    for (const char* at = written; (at = strstr(at, text)); at += strlen(text))
        ++found;
    return found;
}

#define FROM_HOME "sending packet: from 192.0.2.10[58954] to 203.0.113.9[4500]"

// Nobody answers: the first message four times over, then the library gives up.
static void silent(int number, const char* from)
{
    char text[160];
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line("generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) ]");
    snprintf(text, sizeof(text), "%s (740 bytes)", from);
    line(text);
    for (int i = 1; i <= 4; ++i) {
        snprintf(text, sizeof(text), "retransmit %d of request with message ID 0", i);
        line(text);
        snprintf(text, sizeof(text), "%s (740 bytes)", from);
        line(text);
    }
    line("giving up after 4 retransmits");
    snprintf(text, sizeof(text), "peer not responding, trying again (%d/0)", number + 1);
    line(text);
}

// The server answers the first message and not the login.
static void half(int number)
{
    char text[160];
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line("generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) ]");
    line(FROM_HOME " (740 bytes)");
    // The numbers are those of the attempt: the library counts on.
    snprintf(text, sizeof(text), "received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (%d bytes)", 272 + number % 9);
    line(text);
    line("parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]");
    line("selected proposal: IKE:AES_GCM_16_128/PRF_HMAC_SHA2_256/ECP_256");
    snprintf(text, sizeof(text), "establishing CHILD_SA ikev2{%d} reqid 1", number);
    line(text);
    line("generating IKE_AUTH request 1 [ IDi CERTREQ CPRQ(ADDR DNS DOMAIN) SA TSi TSr N(MOBIKE_SUP) ]");
    line(FROM_HOME " (371 bytes)");
    for (int i = 1; i <= 4; ++i) {
        snprintf(text, sizeof(text), "retransmit %d of request with message ID 1", i);
        line(text);
        line(FROM_HOME " (371 bytes)");
    }
    line("giving up after 4 retransmits");
    snprintf(text, sizeof(text), "peer not responding, trying again (%d/0)", number + 1);
    line(text);
}

// The same with a server that was found at port 500: the first message goes
// there, the login to 4500 from the other socket, in every attempt.
static void half_from_two_ports(int number)
{
    char text[160];
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line("generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) ]");
    line("sending packet: from 192.0.2.10[58954] to 203.0.113.9[500] (740 bytes)");
    line("received packet: from 203.0.113.9[500] to 192.0.2.10[58954] (272 bytes)");
    line("parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]");
    line("generating IKE_AUTH request 1 [ IDi CERTREQ CPRQ(ADDR DNS DOMAIN) SA TSi TSr N(MOBIKE_SUP) ]");
    for (int i = 0; i <= 4; ++i)
        line("sending packet: from 192.0.2.10[58955] to 203.0.113.9[4500] (371 bytes)");
    line("giving up after 4 retransmits");
    snprintf(text, sizeof(text), "peer not responding, trying again (%d/0)", number + 1);
    line(text);
}

// Every packet of the attempt is refused by the system.
static void refused_by_the_system(int number)
{
    char text[160];
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line("generating IKE_SA_INIT request 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) ]");
    line(FROM_HOME " (740 bytes)");
    line("error writing to socket: Host is down");
    for (int i = 1; i <= 4; ++i) {
        snprintf(text, sizeof(text), "retransmit %d of request with message ID 0", i);
        line(text);
        line(FROM_HOME " (740 bytes)");
        line("error writing to socket: Host is down");
    }
    line("giving up after 4 retransmits");
    snprintf(text, sizeof(text), "peer not responding, trying again (%d/0)", number + 1);
    line(text);
}

static void begin(void)
{
    char summary[256];
    thinlog_chapter(&log, "lost", summary, sizeof(summary));
    *written = 0;
}

int main(void)
{
    char summary[256];

    // --- nobody answers for an hour and a half
    begin();
    silent(1, FROM_HOME);
    // The first attempt as the library tells it: all thirteen lines.
    CHECK(count("\n") == 13 && count("retransmit ") == 4 && count("sending packet: ") == 5 && count("trying again (2/0)") == 1);
    for (int i = 2; i <= 250; ++i)
        silent(i, FROM_HOME);
    // Then the count and nothing else: 2 to 5 and every tenth.
    CHECK(count("\n") == 13 + 4 + 25);
    CHECK(count("still not connected: attempt ") == 29 && count("nobody answered; the next one begins") == 29);
    CHECK(count("attempt 5 is over") == 1 && count("attempt 6 is over") == 0 && count("attempt 250 is over") == 1);
    CHECK(count("initiating IKE_SA ") == 1 && count("giving up after ") == 1);
    // It answers: that attempt from its first packet on, as it would be without all this.
    *written = 0;
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line(FROM_HOME " (740 bytes)");
    CHECK(!*written);
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (272 bytes)");
    line("parsed IKE_SA_INIT response 0 [ SA KE No ]");
    line("generating IKE_AUTH request 1 [ IDi ]");
    line(FROM_HOME " (371 bytes)");
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (1097 bytes)");
    line("parsed IKE_AUTH response 1 [ IDr CERT AUTH EAP/REQ/ID ]");
    line("generating IKE_AUTH request 2 [ EAP/RES/ID ]");
    line(FROM_HOME " (75 bytes)");
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (97 bytes)");
    CHECK(count("\n") == 9 && count("received packet: ") == 3 && count("sending packet: ") == 2);
    CHECK(thinlog_chapter(&log, "connected", summary, sizeof(summary)));
    CHECK(!strcmp(summary, "connected after 250 attempts without a connection, the server answered in 0 of them; the log has the first in full, "
        "of the others what was new, and not a line of 220"));
    // Nothing is left of it: the next loss begins like the first.
    CHECK(!thinlog_chapter(&log, "lost", summary, sizeof(summary)));
    *written = 0;
    silent(1, FROM_HOME);
    CHECK(count("\n") == 13);

    // --- the server answers the first message and never the login
    begin();
    silent(1, FROM_HOME);
    *written = 0;
    half(2);
    // Told once, from the answer on: which message it was that got no answer.
    CHECK(count("received packet: ") == 1 && count("parsed IKE_SA_INIT response") == 1 && count("generating IKE_AUTH request 1") == 1
        && count("retransmit 4 of request with message ID 1") == 1 && count("giving up after ") == 1 && count("sending packet: ") == 5);
    CHECK(count("attempt 2 is over, the server answered and fell silent") == 1);
    *written = 0;
    for (int i = 3; i <= 40; ++i)
        half(i);
    // And then the count alone, not seventeen lines every 22 seconds for ever.
    CHECK(count("\n") == 3 + 4 && count("the server answered and fell silent") == 7);
    // The network behind it dies altogether: said at once, not at the next tenth.
    *written = 0;
    silent(41, FROM_HOME);
    CHECK(count("\n") == 1 && count("attempt 41 is over, nobody answered") == 1);
    silent(42, FROM_HOME);
    CHECK(count("\n") == 1);
    // And comes back as far as it got before: said in the line about the attempt, and no more.
    *written = 0;
    half(43);
    CHECK(count("\n") == 1 && count("attempt 43 is over, the server answered and fell silent") == 1);
    half(44);
    // Every second attempt answered, for hours: a line each, not the attempt in full each time.
    *written = 0;
    for (int i = 45; i <= 244; i += 2) {
        silent(i, FROM_HOME);
        half(i + 1);
    }
    CHECK(count("\n") == 200 && count("retransmit ") == 0 && count("received packet: ") == 0);
    // The login gets through at last: from the answer that is new, in full.
    *written = 0;
    line("initiating IKE_SA ikev2[2] to 203.0.113.9");
    line(FROM_HOME " (740 bytes)");
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (272 bytes)");
    line("parsed IKE_SA_INIT response 0 [ SA KE No N(NATD_S_IP) N(NATD_D_IP) N(FRAG_SUP) N(HASH_ALG) N(CHDLESS_SUP) N(MULT_AUTH) ]");
    line("generating IKE_AUTH request 1 [ IDi CERTREQ CPRQ(ADDR DNS DOMAIN) SA TSi TSr N(MOBIKE_SUP) ]");
    line(FROM_HOME " (371 bytes)");
    CHECK(!*written);
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (1097 bytes)");
    line("parsed IKE_AUTH response 1 [ IDr CERT AUTH EAP/REQ/ID ]");
    line("generating IKE_AUTH request 2 [ EAP/RES/ID ]");
    line(FROM_HOME " (75 bytes)");
    line("received packet: from 203.0.113.9[4500] to 192.0.2.10[58954] (97 bytes)");
    line("parsed IKE_AUTH response 2 [ EAP/REQ/MSCHAPV2 ]");
    line("generating IKE_AUTH request 3 [ EAP/RES/MSCHAPV2 ]");
    line("parsed IKE_AUTH response 3 [ EAP/REQ/MSCHAPV2 ]");
    CHECK(count("\n") == 8);
    CHECK(thinlog_chapter(&log, "connected", summary, sizeof(summary)) && strstr(summary, "after 244 attempts") && strstr(summary, "answered in 141 of them"));

    // --- which message it is that gets no answer stays visible
    begin();
    silent(1, FROM_HOME);
    half(2);
    *written = 0;
    // The first message again, although attempts got further than that before.
    silent(3, FROM_HOME);
    CHECK(count("\n") == 1);
    // And the login: the number of the message is not levelled.
    line("retransmit 1 of request with message ID 2");
    line("retransmit 1 of request with message ID 2");
    CHECK(count("retransmit 1 of request with message ID 2") == 1);
    // Other numbers are: the identifier of the question for the password is the server's choice.
    line("server requested EAP_MSCHAPV2 authentication (id 0x1B)");
    line("server requested EAP_MSCHAPV2 authentication (id 0xFE)");
    line("server requested EAP_MSCHAPV2 authentication (id 0x07)");
    CHECK(count("server requested EAP_MSCHAPV2") == 1);

    // --- a server found at port 500: two ways in every attempt
    begin();
    silent(1, FROM_HOME);
    *written = 0;
    half_from_two_ports(2);
    CHECK(count("to 203.0.113.9[500]") == 1 && count("to 203.0.113.9[4500]") == 5);
    *written = 0;
    for (int i = 3; i <= 60; ++i)
        half_from_two_ports(i);
    CHECK(count("sending packet: ") == 0 && count("\n") == 3 + 6);

    // --- the system takes none of the packets, then takes them again
    begin();
    refused_by_the_system(1);
    CHECK(count("Host is down") == 5);
    *written = 0;
    for (int i = 2; i <= 30; ++i)
        refused_by_the_system(i);
    CHECK(count("\n") == 4 + 3 && count("the system took none of its packets") == 7 && count("Host is down") == 0);
    // No line of the system any more, and still it is told at once.
    *written = 0;
    silent(31, FROM_HOME);
    CHECK(count("\n") == 1 && count("attempt 31 is over, nobody answered") == 1);
    refused_by_the_system(32);
    CHECK(count("\n") == 2 && count("attempt 32 is over, the system took none of its packets") == 1);

    // --- the network goes and comes while the server is silent
    begin();
    silent(1, FROM_HOME);
    silent(2, FROM_HOME);
    *written = 0;
    silent(3, "sending packet: from 0.0.0.0[58954] to 203.0.113.9[4500]"); // no network
    CHECK(count("sending packet: from 0.0.0.0") == 1 && count("\n") == 2);
    line("unable to determine source address, faking NAT situation");
    line("error writing to socket: Network is unreachable");
    silent(4, "sending packet: from 0.0.0.0[58954] to 203.0.113.9[4500]");
    line("unable to determine source address, faking NAT situation");
    CHECK(count("sending packet: ") == 1 && count("unable to determine") == 1);
    *written = 0;
    silent(5, FROM_HOME); // back, with the address it had
    CHECK(count(FROM_HOME) == 1);
    silent(6, "sending packet: from 0.0.0.0[58954] to 203.0.113.9[4500]"); // gone again
    CHECK(count("sending packet: from 0.0.0.0") == 1);
    silent(7, "sending packet: from 198.51.100.7[58954] to 203.0.113.9[4500]"); // another network
    silent(8, "sending packet: from 198.51.100.7[58954] to 203.0.113.9[4500]");
    CHECK(count("sending packet: from 198.51.100.7") == 1 && count("sending packet: ") == 3);

    // --- what the system refuses, by its reason
    begin();
    for (int i = 0; i < 9; ++i)
        line("error writing to socket: Network is unreachable");
    CHECK(count("Network is unreachable") == 5);
    for (int i = 0; i < 9; ++i)
        line("error writing to socket: No route to host");
    line("a socket could not be bound to interface 7");
    line("sending packet failed: 10051");
    line("sending packet failed: 10013");
    CHECK(count("No route to host") == 5 && count("could not be bound") == 1 && count("sending packet failed") == 2);
    // The same in a session that is up. Not of the network: an ordinary line with these words.
    CHECK(thinlog_line(&log, false, true, true, "error writing to socket: No route to host", now, own, sizeof(own)) == THIN_DROP);
    CHECK(thinlog_line(&log, false, true, false, "error writing to socket: No route to host", now, own, sizeof(own)) == THIN_WRITE);
    // The numbers of Windows are the reason: each has its own five.
    for (int i = 0; i < 9; ++i)
        line("sending packet failed: 10051");
    CHECK(count("sending packet failed: 10051") == 5 && count("sending packet failed: 10013") == 1);
    // More reasons than there are places for: the rest together gets five.
    *written = 0;
    for (int i = 0; i < 20; ++i) {
        char text[64];
        snprintf(text, sizeof(text), "error writing to socket: reason %c", 'a' + i);
        line(text);
        line(text);
    }
    CHECK(count("error writing to socket: reason ") == 3 * 2 + 5); // five places were taken, three are left
    // Anew after a quiet while: a session may be up for days.
    CHECK(thinlog_line(&log, false, true, true, "error writing to socket: No route to host", now, own, sizeof(own)) == THIN_DROP);
    now += 11 * 60 * 1000;
    CHECK(thinlog_line(&log, false, true, true, "error writing to socket: No route to host", now, own, sizeof(own)) == THIN_WRITE);

    // --- nothing of a session that is up is touched, lost or not
    begin();
    for (int i = 0; i < 50; ++i)
        CHECK(thinlog_line(&log, false, true, false, "retransmit 1 of request with message ID 7", now, own, sizeof(own)) == THIN_WRITE);
    silent(1, FROM_HOME);
    silent(2, FROM_HOME);
    CHECK(thinlog_line(&log, true, false, false, "giving up after 4 retransmits", now, own, sizeof(own)) == THIN_DROP);
    CHECK(thinlog_line(&log, true, true, false, "giving up after 4 retransmits", now, own, sizeof(own)) == THIN_WRITE);

    // --- more kinds of lines than there is room for: written, not lost
    begin();
    silent(1, FROM_HOME);
    silent(2, FROM_HOME);
    *written = 0;
    for (int i = 0; i < 400; ++i) {
        char text[64];
        snprintf(text, sizeof(text), "a line of the kind %c%c%c", 'a' + i % 26, 'a' + i / 26 % 26, 'a' + i / 676);
        CHECK(line(text) == THIN_WRITE);
    }

    printf("%s\n", failed ? "failed" : "thinlog: ok");
    return failed != 0;
}
