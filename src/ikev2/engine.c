// SPDX-License-Identifier: GPL-2.0-or-later
#include <daemon.h>
#include <library.h>
#include <ipsec.h>
#include <attributes/attribute_handler.h>
#include <attributes/attribute_manager.h>
#include <bus/listeners/listener.h>
#include <bus/listeners/logger.h>
#include <collections/enumerator.h>
#include <credentials/certificates/x509.h>
#include <credentials/sets/callback_cred.h>
#include <credentials/sets/mem_cred.h>
#include <encoding/payloads/certreq_payload.h>
#include <processing/jobs/delete_ike_sa_job.h>
#include <processing/jobs/rekey_child_sa_job.h>
#include <processing/jobs/rekey_ike_sa_job.h>
#include <threading/condvar.h>
#include <threading/mutex.h>
#include <threading/thread.h>
#include <pthread.h>

#include "addresses.h"
#include "engine.h"
#include "exchange.h"
#include "names.h"
#include "platform.h"
#include "probe.h"
#include "thinlog.h"
#include "userland.h"

enum {
    CHILDREN = 16,
    // Milliseconds.
    ANSWER_LIMIT = 3000,     // for the first answer of a gateway
    HANDSHAKE_LIMIT = 15000, // until the password is due
    LOGIN_ANSWER = 4000,     // for the answer to a password that took a while
    LOGIN_LIMIT = 30000,
    // Authorities the gateway is told about, and how many of them may be ones
    // that were added to this computer.
    ASKED = 48,
    ASKED_OWN = 24,
    // Bytes of a packet inside the tunnel. The second one is what every network
    // has to take, with all that is put around it.
    SMALL_PING = 84,
    SAFE_SIZE = 1280,
};

// Most public servers have their certificate from one of these.
static const char* const common[] = { "ISRG Root", "DigiCert", "USERTrust", "Sectigo", "GlobalSign", "Go Daddy", "GTS Root",
    "Amazon Root", "Certum" };

typedef struct {
    uint8_t key[HASH_SIZE_SHA1];
    int rank; // 0: added to this computer, then as in the list above
} authority_t;

typedef struct {
    uint32_t id;
    networks_t networks;
} child_t;

static struct {
    mutex_t* mutex;
    condvar_t* changed;
    engine_settings_t settings;
    bool initialized; // libcharon is there

    engine_stage_t stage;
    int64_t since;        // when it began
    uint32_t session;     // unique id of the IKE_SA it is about
    bool answered;        // the gateway has said something
    // After a change of the network: does the gateway still answer, over
    // whatever way there is now? "told": somebody waits to hear that it does.
    bool asked, told, quiet; // quiet: it was reported as lost meanwhile
    int64_t asked_at;
    bool verified;        // and proved who it is
    bool release;         // the question for the password waits no longer
    bool waited;          // the gateway was kept waiting for the password
    bool stopping;
    char password[ENGINE_SECRET];
    bool has_password;
    char code[64];        // why the attempt failed: the first reason counts

    child_t children[CHILDREN]; // what each CHILD_SA carries now
    networks_t routes;          // what is installed
    uint64_t received, received_packets, sent, sent_packets; // through all of them, whenever they were
    uint64_t esp_received, esp_sent; // as they travel: what arrives and is not understood is seen here
    uint64_t asked_by_us;  // of those: our own questions
    uint32_t unsent;       // what the system did not take
    bool got_name, got_ping, got_refusal; // from the name servers

    // Does the data get through as well? See look_after_data().
    probe_t probe;
    bool unsaid;           // "connected" waits for the proof
    bool works;            // the name server has answered a question of ours in this session
    bool stalled;          // told: nothing comes through
    bool confirmed;        // told: something does, since the last login
    bool doubt;            // the last thing found out about it was that, or it is suspected
    int64_t up_at, login_at, told_at; // up_at: until the figures for the log are due
    int64_t proving_since, probed_at;
    int64_t bare_since;    // since when there is a session and no CHILD_SA
    bool reopened;         // and one was asked for
    int64_t heard_at;      // when something last came out of the tunnel; 0: never
    // An answer: from somebody a packet went to, of the person or of ours. What
    // merely arrives proves the way here, and nothing about the way there.
    int64_t answered_at;
    uint64_t answers;
    exchanges_t exchanges; // who began to talk to whom
    uint32_t unsent_before; // "unsent" when the proof began,
    uint64_t esp_before;   // and how many packets had gone to the socket by then
    int64_t unsent_at;     // when the system last refused a packet
    thinlog_t thin;        // what the log has of the attempts since the loss
    bool thin_taken;       // one thread at a time
    bool cut_now;          // tests: the gateway is silent, for "cut 2"
    int64_t way_asked_at;  // while the gateway is silent: when the system was last asked for its way there,
    int64_t no_way_since;  // and since when it has had none
    bool no_way;           // that is why it ends: nothing reaches the gateway while the routes are there
    int64_t alone_since;   // since when packets leave and nothing comes back
    uint32_t alone;        // how many
    int64_t alone_last;    // the last of them
    uint8_t known[4][4];   // addresses that packets came from, for the case that the name server is down
    int known_count;
    uint8_t alone_to[4];   // where the first one went, and
    bool alone_apart;      // whether another went somewhere else
    uint32_t pinged;       // the largest ping that came back
    int size_tries;        // of the look at large packets
    bool sized;
    char cipher[128];
    bool open, configured;
    tunnel_settings_t applied;
    uint8_t address[4];
    uint8_t dns[PLATFORM_DNS][4];
    int dns_count;
    char domains[PLATFORM_DOMAINS][PLATFORM_DOMAIN];
    int domain_count;

    peer_cfg_t* peer;
    child_cfg_t* child;
    mem_cred_t* trusted;
    authority_t* authorities;
    int authority_count;
    callback_cred_t* secrets;
    thread_t* reader;
} engine;

// ---------------------------------------------------------------- reporting

FILE* engine_events;

void engine_event(const char* name, const char* format, ...)
{
    // One write a line: the listener threads and the main one report both. The
    // library is not there yet at the first event, and gone at the last one.
    static char text[65536];
    static pthread_mutex_t once = PTHREAD_MUTEX_INITIALIZER;
    va_list args;
    pthread_mutex_lock(&once);
    va_start(args, format);
    vsnprintf(text, sizeof(text), format, args);
    va_end(args);
    fprintf(engine_events, "{\"event\":\"%s\"%s%s}\n", name, *text ? "," : "", text);
    fflush(engine_events);
    pthread_mutex_unlock(&once);
}

// What a gateway wrote into its certificate, made harmless for a JSON string.
static void harmless(char* text)
{
    for (; *text; ++text)
        if (*text == '"' || *text == '\\' || (unsigned char)*text < ' ' || *text == 127)
            *text = '?';
}

static void enter(engine_stage_t stage)
{
    engine.stage = stage;
    engine.since = platform_clock();
    engine.changed->broadcast(engine.changed);
}

static void problem(const char* code)
{
    engine.mutex->lock(engine.mutex);
    if (!*engine.code)
        snprintf(engine.code, sizeof(engine.code), "%s", code);
    engine.mutex->unlock(engine.mutex);
}

// ------------------------------------------- the log while nobody connects
// (thinlog.h says what is written and what is not.)

// Something else begins: a session that is up, a loss, the end. How many
// attempts there were and how much of them the log has is said once.
static void new_chapter(const char* then)
{
    char summary[256];
    while (__atomic_test_and_set(&engine.thin_taken, __ATOMIC_ACQUIRE)) { }
    const bool some = thinlog_chapter(&engine.thin, then, summary, sizeof(summary));
    __atomic_clear(&engine.thin_taken, __ATOMIC_RELEASE);
    if (some)
        fprintf(stderr, "%s\n", summary);
}

// The log of the library, without the name of the person: it goes to a file
// that is sent around when something does not work.
METHOD(logger_t, write_log, void, logger_t* this, debug_t group, level_t level, int thread, ike_sa_t* ike_sa, const char* message)
{
    const char *user = engine.settings.user, *found;
    const size_t length = strlen(user);
    char line[2048], own[160];
    size_t used = 0;
    const engine_stage_t stage = engine.stage;
    const int64_t now = platform_clock();
    const bool net = group == DBG_NET, established = ike_sa && ike_sa->get_state(ike_sa) == IKE_ESTABLISHED;
    // What this computer could not send looks like a network that drops it: all
    // of it is counted, whatever the log gets of it.
    if (net && thinlog_refusal(message)) {
        __atomic_store_n(&engine.unsent_at, now, __ATOMIC_RELAXED);
        __atomic_add_fetch(&engine.unsent, 1, __ATOMIC_RELAXED);
    }
    while (__atomic_test_and_set(&engine.thin_taken, __ATOMIC_ACQUIRE)) { }
    const thin_t becomes = thinlog_line(&engine.thin, stage == STAGE_LOST, established, net, message, now, own, sizeof(own));
    __atomic_clear(&engine.thin_taken, __ATOMIC_RELEASE);
    if (becomes == THIN_DROP)
        return;
    if (becomes == THIN_OWN)
        message = own;
    // Nothing of the routine of a session that is up: its packets, the question
    // whether the gateway is there, and what keeps a router between them awake
    // (a line every 20 seconds while nothing else is sent).
    else if (stage == STAGE_UP && level > 0 && !(net && thinlog_refusal(message))
        && (net || group == DBG_ENC || !strcmp(message, "sending DPD request") || !strncmp(message, "sending keep alive", 18)))
        return;
    while (length > 1 && (found = strstr(message, user)) && used + (size_t)(found - message) + 8 < sizeof(line)) {
        memcpy(line + used, message, (size_t)(found - message));
        used += (size_t)(found - message);
        memcpy(line + used, "<user>", 6);
        used += 6;
        message = found + length;
    }
    snprintf(line + used, sizeof(line) - used, "%s", message);
    fprintf(stderr, "[%s] %s\n", enum_to_name(debug_names, group), line);
}
METHOD(logger_t, log_level, level_t, logger_t* this, debug_t group)
{
    // A line for every packet above that.
    return group == DBG_ESP || group == DBG_NET ? min(engine.settings.log_level, 1) : engine.settings.log_level;
}
static logger_t logger;

// ------------------------------------------------- the networks, as routes

static bool collect(child_sa_t* child_sa, networks_t* networks)
{
    enumerator_t* selectors = child_sa->create_ts_enumerator(child_sa, FALSE);
    traffic_selector_t* selector;
    const char* why = "";
    bool good = true;
    while (good && selectors->enumerate(selectors, &selector)) {
        const ts_type_t type = selector->get_type(selector);
        if (type != TS_IPV4_ADDR_RANGE && type != TS_IPV6_ADDR_RANGE)
            continue;
        // A route knows nothing about ports. What the gateway leaves out is
        // dropped by the IPsec policy, it does not go around the VPN.
        if (selector->get_protocol(selector) || selector->get_from_port(selector) != 0
            || selector->get_to_port(selector) != 65535)
            engine_event("limited", "\"protocol\":%d,\"from\":%d,\"to\":%d", selector->get_protocol(selector),
                selector->get_from_port(selector), selector->get_to_port(selector));
        const chunk_t from = selector->get_from_address(selector), to = selector->get_to_address(selector);
        good = from.len == (type == TS_IPV4_ADDR_RANGE ? 4 : 16) && to.len == from.len
            && networks_add_range(networks, type == TS_IPV4_ADDR_RANGE ? 4 : 6, from.ptr, to.ptr, &why);
    }
    selectors->destroy(selectors);
    if (!good)
        engine_event("refused", "\"what\":\"networks\",\"why\":\"%s\"", why);
    networks_normalize(networks);
    return good;
}

static child_t* find_child(uint32_t id)
{
    for (int i = 0; i < CHILDREN; ++i)
        if (engine.children[i].id == id)
            return &engine.children[i];
    return NULL;
}

static void drop_child(uint32_t id)
{
    child_t* child = find_child(id);
    if (child) {
        networks_clear(&child->networks);
        child->id = 0;
    }
}

static bool ipv4_usable(const uint8_t* a)
{
    return a[0] != 0 && a[0] != 127 && a[0] < 224 && !(a[0] == 169 && a[1] == 254);
}

// Makes the computer look like what all the CHILD_SAs carry together. Called
// with the lock held.
static bool apply(char error[PLATFORM_ERROR])
{
    networks_t all = { 0 }, wanted = { 0 };
    int added = 0, removed = 0;
    bool good = true;
    for (int i = 0; i < CHILDREN && good; ++i)
        for (size_t n = 0; n < engine.children[i].networks.count && good; ++n)
            good = networks_append(&all, &engine.children[i].networks.items[n]);
    networks_normalize(&all);
    good = good && networks_to_routes(&all, &wanted, platform_spares_zero());
    const bool full = networks_cover_all(&all, 4);

    tunnel_settings_t next;
    memset(&next, 0, sizeof(next));
    next.mtu = engine.settings.mtu;
    memcpy(next.address, engine.address, 4);
    // A name server that no CHILD_SA leads to can only keep names from being
    // found. The gateway may open the way to it later.
    int unreachable = 0;
    for (int i = 0; i < engine.dns_count; ++i) {
        if (networks_include(&all, 4, engine.dns[i]))
            memcpy(next.dns[next.dns_count++], engine.dns[i], 4);
        else
            ++unreachable;
    }
    // Domains matter only if a part of the traffic stays outside (RFC 8598, 2).
    if (!full) {
        next.domain_count = engine.domain_count;
        memcpy(next.domains, engine.domains, sizeof(next.domains));
    }
    if (good && !engine.open)
        engine.open = good = platform_open(error);
    if (good && (!engine.configured || memcmp(&next, &engine.applied, sizeof(next)))) {
        const bool moved = engine.configured && memcmp(next.address, engine.applied.address, 4);
        good = platform_configure(&next, error);
        // On macOS a route keeps the address of the computer it was made with,
        // and what leaves from the old one is not taken into the tunnel.
        for (size_t i = 0; good && moved && i < engine.routes.count; ++i) {
            platform_route(&engine.routes.items[i], false, error);
            good = platform_route(&engine.routes.items[i], true, error) || !*error;
        }
        engine.applied = next;
        engine.configured = good;
        if (good && unreachable)
            engine_event("dns", "\"unreachable\":%d", unreachable);
    }
    // Add first: nothing that stays reachable leaves the tunnel meanwhile.
    for (size_t i = 0; good && i < wanted.count; ++i)
        if (!networks_contains(&engine.routes, &wanted.items[i])) {
            good = platform_route(&wanted.items[i], true, error);
            added += good;
            if (!good && !*error) {
                // This very network has a route already: the one the computer
                // is in, or another VPN. It stays theirs, also in the end.
                char text[NETWORK_TEXT];
                network_text(&wanted.items[i], text);
                engine_event("taken", "\"network\":\"%s\"", text);
                memmove(&wanted.items[i], &wanted.items[i + 1], (--wanted.count - i) * sizeof(*wanted.items));
                --i;
                good = true;
            }
        }
    for (size_t i = 0; good && i < engine.routes.count; ++i)
        if (!networks_contains(&wanted, &engine.routes.items[i])) {
            good = platform_route(&engine.routes.items[i], false, error);
            removed += good;
        }
    if (good) {
        char *list = malloc(all.count * (NETWORK_TEXT + 3) + 1), *end = list, one[NETWORK_TEXT];
        *list = 0;
        for (size_t i = 0; i < all.count; ++i) {
            network_text(&all.items[i], one);
            end += sprintf(end, "%s\"%s\"", i ? "," : "", one);
        }
        engine_event("networks", "\"full\":%s,\"count\":%d,\"added\":%d,\"removed\":%d,\"list\":[%s]",
            full ? "true" : "false", (int)all.count, added, removed, list);
        free(list);
        networks_clear(&engine.routes);
        engine.routes = wanted;
    } else {
        networks_clear(&wanted);
    }
    networks_clear(&all);
    return good;
}

static bool take_address(ike_sa_t* ike_sa)
{
    enumerator_t* vips = ike_sa->create_virtual_ip_enumerator(ike_sa, TRUE);
    host_t* vip;
    bool found = false;
    while (vips->enumerate(vips, &vip))
        if (!found && vip->get_family(vip) == AF_INET && ipv4_usable(vip->get_address(vip).ptr)) {
            memcpy(engine.address, vip->get_address(vip).ptr, 4);
            found = true;
        }
    vips->destroy(vips);
    return found;
}

// Packets of this computer that somebody should answer. Computers also talk to
// everybody around them, in every network and without end; that does not count.
static void count_unanswered(const uint8_t* packet, int size)
{
    const int64_t now = platform_clock();
    if (size < 24 || packet[0] >> 4 != 4 || packet[16] >= 224 || (packet[9] != IPPROTO_TCP && packet[9] != IPPROTO_UDP && packet[9] != IPPROTO_ICMP))
        return;
    if (packet[9] == IPPROTO_UDP) {
        const int head = (packet[0] & 15) * 4, port = head + 4 <= size ? packet[head + 2] << 8 | packet[head + 3] : 0;
        if (port == 137 || port == 138 || port == 1900 || port == 5353 || port == 5355)
            return;
    }
    // The last word of an exchange needs no answer: a new one begins later.
    if (now - engine.alone_last > engine.settings.alone * 1000)
        __atomic_store_n(&engine.alone, 0, __ATOMIC_RELAXED);
    engine.alone_last = now;
    if (__atomic_add_fetch(&engine.alone, 1, __ATOMIC_RELAXED) == 1) {
        memcpy(engine.alone_to, packet + 16, 4);
        engine.alone_apart = false;
        __atomic_store_n(&engine.alone_since, now, __ATOMIC_RELAXED);
    } else if (memcmp(engine.alone_to, packet + 16, 4)) {
        engine.alone_apart = true;
    }
}

static void* read_tunnel(void* unused)
{
    uint8_t* packet = malloc(65536);
    int size;
    while ((size = platform_read(packet, 65536)) > 0) {
        __atomic_add_fetch(&engine.sent, (uint64_t)size, __ATOMIC_RELAXED);
        __atomic_add_fetch(&engine.sent_packets, 1, __ATOMIC_RELAXED);
        // Only what somebody should answer: not our part of what others began.
        if (exchange_sent(&engine.exchanges, packet, (size_t)size, platform_clock()))
            count_unanswered(packet, size);
        ip_packet_t* ip = ip_packet_create(chunk_clone(chunk_create(packet, size)));
        if (ip)
            ipsec->processor->queue_outbound(ipsec->processor, ip);
    }
    free(packet);
    return NULL;
}

// ------------------------------------------------------------ what happens

static void begin_to_prove(void);
static void say_connected(const char* name);

// It is there: something came from it that nobody else could have sent.
static void heard(void)
{
    engine.mutex->lock(engine.mutex);
    const bool tell = engine.asked && engine.stage == STAGE_UP && (engine.told || engine.quiet);
    // It answers over the way there is now. Whether the data does too is
    // another question, and so is how large it may be.
    if (engine.stage == STAGE_UP && engine.asked && (engine.works || engine.doubt || engine.unsaid)) {
        engine.sized = false;
        engine.size_tries = 0;
        __atomic_store_n(&engine.pinged, 0, __ATOMIC_RELAXED);
        begin_to_prove();
    }
    if (engine.stage == STAGE_UP)
        engine.asked = engine.told = engine.quiet = false;
    engine.mutex->unlock(engine.mutex);
    if (tell)
        engine_event("answered", "");
}

// From now on it is made again, and the routes stay where they are.
static void lost(void)
{
    if (engine.unsaid)
        say_connected("connected"); // it was, for a moment
    engine_event("lost", "");
    engine.answered = engine.asked = engine.told = engine.quiet = engine.unsaid = engine.stalled = false;
    engine.proving_since = 0;
    new_chapter("lost");
    enter(STAGE_LOST);
}

static void say_connected(const char* name)
{
    const uint8_t *a = engine.applied.address, *g = engine.settings.gateway.addresses[engine.settings.gateway.found];
    char dns[128] = "", *domains = malloc((size_t)engine.applied.domain_count * (PLATFORM_DOMAIN + 3) + 1), *end = domains;
    *domains = 0;
    for (int i = 0; i < engine.applied.dns_count; ++i)
        snprintf(dns + strlen(dns), sizeof(dns) - strlen(dns), "%s\"%u.%u.%u.%u\"", i ? "," : "",
            engine.applied.dns[i][0], engine.applied.dns[i][1], engine.applied.dns[i][2], engine.applied.dns[i][3]);
    for (int i = 0; i < engine.applied.domain_count; ++i)
        end += sprintf(end, "%s\"%s\"", i ? "," : "", engine.applied.domains[i]);
    engine_event(name,
        "\"address\":\"%u.%u.%u.%u\",\"dns\":[%s],\"domains\":[%s],\"mtu\":%d,\"interface\":\"%s\",\"cipher\":\"%s\","
        "\"gateway\":\"%u.%u.%u.%u\"",
        a[0], a[1], a[2], a[3], dns, domains, engine.applied.mtu, platform_interface(), engine.cipher, g[0], g[1], g[2], g[3]);
    free(domains);
}

// --- does the data get through as well?

static void send_probe(size_t length, uint8_t* packet)
{
    ip_packet_t* ip = length ? ip_packet_create(chunk_clone(chunk_create(packet, length))) : NULL;
    if (ip) {
        ++engine.asked_by_us;
        ipsec->processor->queue_outbound(ipsec->processor, ip);
    }
}

// To every name server of the VPN: they are the only ones there we know. Without
// one a ping to the first address of a network may still find somebody; that it
// does not proves nothing.
static void ask_them(size_t ping)
{
    enum { HOPS_ANYWHERE = 64, HOPS_NEXT_DOOR = 1 }; // FAR alone is a macro of Windows
    uint8_t packet[PROBE_SIZE];
    int left = engine.applied.dns_count ? 0 : 4;
    engine.probed_at = platform_clock();
    for (int i = 0; i < CHILDREN && left; ++i)
        for (size_t n = 0; n < engine.children[i].networks.count && left; ++n) {
            const network_t* network = &engine.children[i].networks.items[n];
            uint8_t first[4];
            if (network->family != 4 || network->length < 8 || network->length > 30)
                continue;
            memcpy(first, network->address, 4);
            first[3] |= 1;
            send_probe(probe_ping(&engine.probe, packet, first, ping, HOPS_ANYWHERE), packet);
            --left;
        }
    for (int i = 0; i < engine.applied.dns_count; ++i) {
        send_probe(probe_ping(&engine.probe, packet, engine.applied.dns[i], ping, HOPS_ANYWHERE), packet);
        if (ping == SMALL_PING)
            send_probe(probe_question(&engine.probe, packet, engine.applied.dns[i], engine.domain_count ? engine.domains[0] : ""), packet);
    }
    if (ping != SMALL_PING)
        return;
    // A name server may be down behind a tunnel that is all right. One step only,
    // and the gateway says that this was not enough; and those who were there.
    if (engine.applied.dns_count)
        send_probe(probe_ping(&engine.probe, packet, engine.applied.dns[0], ping, HOPS_NEXT_DOOR), packet);
    for (int i = 0; i < engine.known_count; ++i)
        send_probe(probe_ping(&engine.probe, packet, engine.known[i], ping, HOPS_ANYWHERE), packet);
}

static void begin_to_prove(void)
{
    engine.proving_since = platform_clock();
    engine.unsent_before = __atomic_load_n(&engine.unsent, __ATOMIC_RELAXED);
    engine.esp_before = __atomic_load_n(&engine.esp_sent, __ATOMIC_RELAXED);
    ask_them(SMALL_PING);
}

// For whoever has to find out later where it was stuck: with us, in the network
// or behind the gateway.
static void write_figures(const char* when)
{
    const int64_t heard = __atomic_load_n(&engine.heard_at, __ATOMIC_RELAXED);
    char last[96] = "nothing has come out of the tunnel", server[96] = "none";
    if (heard)
        snprintf(last, sizeof(last), "the last one %lld s ago, %llu of them answers to what was sent", (long long)(platform_clock() - heard) / 1000,
            (unsigned long long)__atomic_load_n(&engine.answers, __ATOMIC_RELAXED));
    if (engine.applied.dns_count)
        snprintf(server, sizeof(server), "%s%s%s%s", engine.got_name ? "answers questions" : "answers no question", engine.got_ping ? ", answers pings" : ", answers no ping",
            engine.got_refusal ? ", refused by somebody" : "", engine.works ? "" : " (not a word from it)");
    fprintf(stderr, "data %s: %llu packets (%llu bytes) of this computer sent, %llu (%llu) received, %s; ESP packets sent %llu (%llu of them our own questions), "
        "received %llu; not taken by the system %u; name server of the VPN: %s\n", when, (unsigned long long)__atomic_load_n(&engine.sent_packets, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&engine.sent, __ATOMIC_RELAXED), (unsigned long long)__atomic_load_n(&engine.received_packets, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&engine.received, __ATOMIC_RELAXED), last, (unsigned long long)__atomic_load_n(&engine.esp_sent, __ATOMIC_RELAXED),
        (unsigned long long)engine.asked_by_us, (unsigned long long)__atomic_load_n(&engine.esp_received, __ATOMIC_RELAXED),
        (unsigned)__atomic_load_n(&engine.unsent, __ATOMIC_RELAXED), server);
}

// "refused": how many packets the system itself did not take, when that is why.
static void say_data(bool flows, int64_t after, uint32_t refused)
{
    engine.stalled = engine.doubt = !flows;
    engine.confirmed = flows;
    engine_event("data", "\"flows\":%s,\"after\":%lld,\"refused\":%u", flows ? "true" : "false", (long long)after, flows ? 0 : refused);
}

// A network that lets IKE through may still drop the data, which are packets of
// another kind on the same port: then all is well for the library, and nothing
// works for the person. So a new connection is one only when something came out
// of the tunnel, and later the same is asked when packets leave and none return.
// Without a name server to ask there is only that: packets of the person, and
// never an answer to any of them.
//
// Whether the gateway answers has to be known as well: when neither does, there
// is no network. True: ask it. The answer comes to heard(), or does not come.
static bool look_after_data(void)
{
    // Not "heard": what only arrives says nothing about what leaves.
    const int64_t now = platform_clock(), heard = __atomic_load_n(&engine.answered_at, __ATOMIC_RELAXED),
        since = __atomic_load_n(&engine.alone_since, __ATOMIC_RELAXED);
    const uint32_t alone = __atomic_load_n(&engine.alone, __ATOMIC_RELAXED);
    // The system itself takes none of them, the latest ones included (they are
    // sent once a second): there is nothing to wait for. A few that were refused
    // while the address of the computer changed, or because a queue was full,
    // say nothing.
    const uint32_t unsent = __atomic_load_n(&engine.unsent, __ATOMIC_RELAXED) - engine.unsent_before;
    const bool refused = unsent >= 3 && now - __atomic_load_n(&engine.unsent_at, __ATOMIC_RELAXED) < 1500
        && unsent >= __atomic_load_n(&engine.esp_sent, __ATOMIC_RELAXED) - engine.esp_before;
    if (engine.proving_since) {
        if (heard >= engine.proving_since) {
            say_data(true, heard - engine.proving_since, 0);
            engine.proving_since = 0;
        } else if (now - engine.proving_since > (refused ? 2000 : engine.settings.prove * 1000)) {
            if (!engine.stalled) {
                write_figures("does not get through");
                say_data(false, now - engine.proving_since, refused ? unsent : 0);
            }
            engine.proving_since = 0;
        } else if (now - engine.probed_at >= 1000) {
            ask_them(SMALL_PING);
        }
        if (!engine.proving_since && engine.unsaid) {
            engine.unsaid = false;
            say_connected("connected");
        }
    } else if (engine.stalled) {
        if (heard > engine.told_at)
            say_data(true, heard - engine.told_at, 0);
        else if (now - engine.probed_at >= 5000)
            ask_them(SMALL_PING);
    } else if (heard > engine.login_at && !engine.confirmed) {
        say_data(true, heard - engine.login_at, 0); // nobody was asked, and it came by itself
    } else if (engine.settings.prove && since && now - since > engine.settings.alone * 1000
        && (engine.works && engine.applied.dns_count ? alone >= 3 : !heard && alone >= 5 && engine.alone_apart)) {
        __atomic_store_n(&engine.alone, 0, __ATOMIC_RELAXED); // counted anew after this
        __atomic_store_n(&engine.alone_since, 0, __ATOMIC_RELAXED);
        return engine.doubt = true;
    }
    if (engine.stalled && !engine.told_at)
        engine.told_at = now;
    else if (!engine.stalled)
        engine.told_at = 0;
    return false;
}

// Small packets pass and large ones do not: for a person that is a VPN that
// hangs at every page. A smaller size for our interface cures it, for the other
// side as well: it learns it when a connection begins.
static void look_at_size(void)
{
    char error[PLATFORM_ERROR] = "";
    const uint32_t pinged = __atomic_load_n(&engine.pinged, __ATOMIC_RELAXED), full = (uint32_t)engine.settings.mtu;
    if (engine.sized || !pinged || engine.settings.mtu_fixed || full <= SAFE_SIZE || engine.proving_since || engine.stalled)
        return;
    if (pinged >= full) {
        engine.sized = true;
        fprintf(stderr, "packets of %u bytes get through\n", full);
    } else if (pinged >= SAFE_SIZE) {
        engine.sized = true;
        engine.settings.mtu = SAFE_SIZE;
        fprintf(stderr, "packets of %u bytes do not get through, of %d they do: the tunnel takes no larger ones from now on\n", full, SAFE_SIZE);
        if (!apply(error))
            fprintf(stderr, "%s\n", error);
        engine_event("size", "\"mtu\":%d", engine.settings.mtu);
    } else if (platform_clock() - engine.probed_at >= 1000) {
        // Three of the full size first. Neither comes back when the server
        // wants no large pings: then nothing is known, and nothing is changed.
        if (engine.size_tries < 6)
            ask_them(engine.size_tries++ < 3 ? full : SAFE_SIZE);
        else
            engine.sized = true;
    }
}

// Asked of the system itself, for the connection our sockets are bound to.
static bool way_holds(void)
{
    const uint8_t* gateway = engine.settings.gateway.addresses[engine.settings.gateway.found];
    way_t way;
    if (engine.settings.cut == 1 || (engine.settings.cut == 2 && engine.cut_now))
        return false;
    return !platform_way(gateway, &way) || platform_reaches(gateway, way.index);
}

// The gateway is silent. Without a network there is nothing to do but wait. But
// when there is one and the system has no way to the gateway for a socket that
// is bound to it, then it is the tunnel itself that stands in the way: nothing
// comes back while it is there, neither this connection nor a look at the other
// door of the server past it. It is given up, and whoever started us begins anew.
static void look_at_way(void)
{
    enum { ASKED_EVERY = 1000, PATIENCE = 3000 };
    const int64_t now = platform_clock();
    if (now - engine.way_asked_at < ASKED_EVERY)
        return;
    engine.way_asked_at = now;
    if (way_holds()) {
        engine.no_way_since = 0;
        return;
    }
    if (!engine.no_way_since)
        engine.no_way_since = now;
    if (now - engine.no_way_since < PATIENCE)
        return;
    // It may have answered while the system was asked.
    engine.mutex->lock(engine.mutex);
    const bool silent = !engine.stopping && (engine.stage == STAGE_LOST || (engine.stage == STAGE_UP && engine.quiet));
    if (silent) {
        if (!*engine.code)
            strcpy(engine.code, "lost");
        engine.no_way = true;
        enter(STAGE_OVER); // engine_stop() takes the routes away first, then the session
    }
    engine.mutex->unlock(engine.mutex);
    if (!silent)
        return;
    fprintf(stderr, "with the routes of the tunnel the system has no way to the VPN server: the tunnel is given up\n");
    engine_event("failure", "\"what\":\"with the routes of the tunnel the system has no way to the VPN server any more\"");
}

METHOD(listener_t, child_updown, bool, listener_t* this, ike_sa_t* ike_sa, child_sa_t* child_sa, bool up)
{
    char error[PLATFORM_ERROR] = "";
    const char* code = NULL;
    const uint32_t id = child_sa->get_unique_id(child_sa);
    engine.mutex->lock(engine.mutex);
    if (up && !engine.stopping && engine.stage != STAGE_OVER) {
        uint8_t before[4];
        memcpy(before, engine.address, 4);
        child_t* child = find_child(0);
        if (!child || !collect(child_sa, &child->networks))
            code = "bad-networks";
        else {
            child->id = id;
            if (!take_address(ike_sa))
                code = "no-address";
            else if (!apply(error))
                code = "network-settings";
            else if (!way_holds()) {
                // Happens on macOS with a route that begins at the address
                // zero: the server lets us in, and not a packet leaves any more.
                // For a session that was up it is a loss like the one that
                // look_at_way() finds: whoever may go on another way does.
                snprintf(error, sizeof(error), "with the routes of the tunnel the system has no way to the VPN server any more");
                code = engine.stage == STAGE_UP || engine.stage == STAGE_LOST ? "lost" : "network-settings";
                engine.no_way = true;
            }
        }
        if (!code && !engine.reader)
            engine.reader = thread_create(read_tunnel, NULL);
        // A new login may bring another address without the old session having
        // been lost: the firewall has to know it.
        if (!code && (engine.stage != STAGE_UP || memcmp(before, engine.address, 4))) {
            const bool first = engine.stage != STAGE_LOST && engine.stage != STAGE_UP;
            snprintf(engine.cipher, sizeof(engine.cipher), "%P", child_sa->get_proposal(child_sa));
            memcpy(engine.probe.from, engine.address, 4);
            engine.stalled = engine.confirmed = false;
            engine.told_at = engine.proving_since = 0;
            engine.login_at = platform_clock();
            if (first)
                engine.up_at = platform_clock();
            // Asked again after a loss: the network may be another one now.
            const bool ask = engine.settings.prove && ((engine.applied.dns_count && (first || engine.works)) || engine.doubt);
            engine.unsaid = first && ask;
            if (!engine.unsaid)
                say_connected(first ? "connected" : "reconnected");
            engine.asked = engine.told = engine.quiet = false;
            new_chapter("connected");
            enter(STAGE_UP);
            if (ask)
                begin_to_prove();
        }
    } else if (!up) {
        drop_child(id);
        bool empty = true;
        for (int i = 0; i < CHILDREN; ++i)
            empty &= !engine.children[i].id;
        // The last one is gone. Either the connection was lost, and then the
        // routes stay so that nothing leaves around the VPN until it is back,
        // or the gateway closed it, and the end of the IKE_SA follows.
        if (!empty && !engine.stopping && !apply(error))
            code = "network-settings";
    }
    engine.mutex->unlock(engine.mutex);
    if (code) {
        if (*error)
            engine_event("failure", "\"what\":\"%s\"", error);
        problem(code);
        engine.mutex->lock(engine.mutex);
        enter(STAGE_OVER);
        engine.mutex->unlock(engine.mutex);
    }
    return TRUE;
}

METHOD(listener_t, child_rekey, bool, listener_t* this, ike_sa_t* ike_sa, child_sa_t* old, child_sa_t* new)
{
    char error[PLATFORM_ERROR] = "";
    engine.mutex->lock(engine.mutex);
    drop_child(old->get_unique_id(old));
    drop_child(new->get_unique_id(new));
    child_t* child = find_child(0);
    bool good = child && collect(new, &child->networks);
    if (good) {
        child->id = new->get_unique_id(new);
        good = apply(error);
        // New keys may come with more networks, and so with new routes.
        if (good && !way_holds()) {
            snprintf(error, sizeof(error), "with the routes of the tunnel the system has no way to the VPN server any more");
            engine.no_way = true;
            good = false;
        }
    }
    if (!good) {
        if (!*engine.code)
            strcpy(engine.code, engine.no_way ? "lost" : *error ? "network-settings" : "bad-networks");
        enter(STAGE_OVER);
    }
    engine.mutex->unlock(engine.mutex);
    if (*error)
        engine_event("failure", "\"what\":\"%s\"", error);
    engine_event("rekeyed", "\"what\":\"child\"");
    return TRUE;
}

METHOD(listener_t, ike_rekey, bool, listener_t* this, ike_sa_t* old, ike_sa_t* new)
{
    engine.mutex->lock(engine.mutex);
    if (engine.session == old->get_unique_id(old))
        engine.session = new->get_unique_id(new);
    engine.mutex->unlock(engine.mutex);
    engine_event("rekeyed", "\"what\":\"ike\"");
    return TRUE;
}

// After a loss libcharon makes a new IKE_SA with the same settings. When no way
// from another network has led to the gateway, this is all it says about it.
METHOD(listener_t, ike_reestablish_post, bool, listener_t* this, ike_sa_t* old, ike_sa_t* new, bool initiated)
{
    engine.mutex->lock(engine.mutex);
    if (initiated && engine.session == old->get_unique_id(old)) {
        engine.session = new->get_unique_id(new);
        engine.verified = false; // it has to be proved again
        // Not when the gateway only wants a new login: the old session works
        // until the new one is there.
        if (engine.stage == STAGE_UP && !engine.stopping && !old->has_condition(old, COND_REAUTHENTICATING))
            lost();
    }
    engine.mutex->unlock(engine.mutex);
    return TRUE;
}

METHOD(listener_t, ike_state_change, bool, listener_t* this, ike_sa_t* ike_sa, ike_sa_state_t state)
{
    if (state != IKE_DESTROYING && state != IKE_DELETING)
        return TRUE;
    engine.mutex->lock(engine.mutex);
    if (engine.session && engine.session == ike_sa->get_unique_id(ike_sa) && !engine.stopping) {
        engine.session = 0;
        if (engine.release && engine.stage != STAGE_UP && engine.stage != STAGE_LOST) {
            // Given up by us, because the password took longer than a gateway
            // waits: when it is there, a new connection begins.
            enter(STAGE_IDLE);
        } else {
            if (!*engine.code)
                strcpy(engine.code, engine.stage == STAGE_UP ? "closed-by-gateway" : "not-connected");
            enter(STAGE_OVER);
        }
    }
    engine.mutex->unlock(engine.mutex);
    return TRUE;
}

// Many gateways send their certificate only if they are asked, and one with
// several chooses by the authorities we name. Not all we know: a Windows with
// five hundred makes eleven kilobytes of that, and strongSwan drops a message
// above ten. So this is written here and not by the library.
static void ask_for_certificate(message_t* message)
{
    certreq_payload_t* wanted = certreq_payload_create_type(CERT_X509);
    int count = 0;
    for (int rank = 0; rank <= (int)countof(common) + 1; ++rank)
        for (int i = 0; i < engine.authority_count && count < (rank ? ASKED : ASKED_OWN); ++i)
            if (engine.authorities[i].rank == rank) {
                wanted->add_keyid(wanted, chunk_from_thing(engine.authorities[i].key));
                ++count;
            }
    message->add_payload(message, (payload_t*)wanted);
}

METHOD(listener_t, message, bool, listener_t* this, ike_sa_t* ike_sa, message_t* message, bool incoming, bool plain)
{
    // The one that says who we are.
    if (!incoming && plain && message->get_request(message) && message->get_payload(message, PLV2_ID_INITIATOR))
        ask_for_certificate(message);
    if (incoming) {
        engine.mutex->lock(engine.mutex);
        engine.answered = true;
        engine.mutex->unlock(engine.mutex);
        // An answer nobody else could give: the first two are not protected yet.
        if (plain && !message->get_request(message) && message->get_exchange_type(message) != IKE_SA_INIT)
            heard();
    }
    return TRUE;
}

static void tell_certificate(certificate_t* certificate, const char* why)
{
    char subject[512], issuer[512];
    snprintf(subject, sizeof(subject), "%Y", certificate->get_subject(certificate));
    snprintf(issuer, sizeof(issuer), "%Y", certificate->get_issuer(certificate));
    harmless(subject);
    harmless(issuer);
    engine_event("certificate", "\"why\":\"%s\",\"subject\":\"%s\",\"issuer\":\"%s\"", why, subject, issuer);
}

// Is the certificate the gateway proved its key for one of the wanted server?
static bool issued_for(certificate_t* certificate, const char* host)
{
    host_t* literal = host_create_from_string((char*)host, 0);
    bool names = false, good = false;
    identification_t* id;
    if (certificate->get_type(certificate) == CERT_X509) {
        x509_t* x509 = (x509_t*)certificate;
        enumerator_t* ids = x509->create_subjectAltName_enumerator(x509);
        while (ids->enumerate(ids, &id)) {
            const chunk_t data = id->get_encoding(id);
            if (id->get_type(id) == ID_FQDN) {
                names = true;
                good |= name_covers((const char*)data.ptr, data.len, host);
            } else if (literal && (id->get_type(id) == ID_IPV4_ADDR || id->get_type(id) == ID_IPV6_ADDR)) {
                good |= chunk_equals(data, literal->get_address(literal));
            }
        }
        ids->destroy(ids);
    }
    // Certificates without a list of names are older than most gateways.
    if (!good && !names) {
        id_part_t part;
        chunk_t data;
        id = certificate->get_subject(certificate);
        enumerator_t* parts = id->create_part_enumerator(id);
        while (parts->enumerate(parts, &part, &data))
            if (part == ID_PART_RDN_CN)
                good |= name_covers((const char*)data.ptr, data.len, host);
        parts->destroy(parts);
    }
    DESTROY_IF(literal);
    return good;
}

// Called when the gateway has proved the key of its certificate and the
// certificate has led to a trusted authority; our login comes after this.
METHOD(listener_t, authorize, bool, listener_t* this, ike_sa_t* ike_sa, bool final, bool* success)
{
    if (final)
        return TRUE;
    auth_cfg_t* proof = ike_sa->get_auth_cfg(ike_sa, FALSE);
    certificate_t* certificate = proof->get(proof, AUTH_RULE_SUBJECT_CERT);
    const char* wanted = *engine.settings.identity ? engine.settings.identity : engine.settings.host;
    if (!certificate) {
        problem("gateway-not-trusted");
        *success = FALSE;
    } else if (!issued_for(certificate, wanted)) {
        tell_certificate(certificate, "name");
        problem("gateway-other-name");
        *success = FALSE;
    } else {
        engine.mutex->lock(engine.mutex);
        engine.verified = true;
        engine.mutex->unlock(engine.mutex);
    }
    return TRUE;
}

METHOD(listener_t, alert, bool, listener_t* this, ike_sa_t* ike_sa, alert_t alert, va_list args)
{
    switch (alert) {
    // "Authentication failed" from a gateway that has not seen a password yet
    // is about something else: it does not know the name it was asked for.
    case ALERT_LOCAL_AUTH_FAILED: {
        engine.mutex->lock(engine.mutex);
        const bool login = engine.stage == STAGE_LOGIN || engine.stage == STAGE_LOST || engine.stage == STAGE_UP;
        engine.mutex->unlock(engine.mutex);
        problem(login ? "auth-refused" : "gateway-refused");
        break;
    }
    case ALERT_PEER_AUTH_FAILED: problem("gateway-not-trusted"); break;
    case ALERT_CERT_NO_ISSUER:
    case ALERT_CERT_UNTRUSTED_ROOT:
        tell_certificate(va_arg(args, certificate_t*), "authority");
        problem("gateway-not-trusted");
        break;
    case ALERT_CERT_EXPIRED:
        tell_certificate(va_arg(args, certificate_t*), "expired");
        problem("gateway-not-trusted");
        break;
    case ALERT_PROPOSAL_MISMATCH_IKE:
    case ALERT_PROPOSAL_MISMATCH_CHILD: problem("no-common-encryption"); break;
    case ALERT_TS_MISMATCH: problem("no-networks"); break;
    case ALERT_VIP_FAILURE: problem("no-address"); break;
    case ALERT_RETRANSMIT_SEND_TIMEOUT:
        engine.mutex->lock(engine.mutex);
        // An old one may still be on its way out when there is a new one.
        if (engine.stage == STAGE_UP && !engine.stopping && ike_sa && ike_sa->get_unique_id(ike_sa) == engine.session)
            lost();
        engine.mutex->unlock(engine.mutex);
        break;
    default: break;
    }
    return TRUE;
}

METHOD(listener_t, narrow, bool, listener_t* this, ike_sa_t* ike_sa, child_sa_t* child_sa, narrow_hook_t type,
    linked_list_t* local, linked_list_t* remote)
{
    // IKE_AUTH only: the first CHILD_SA of a session.
    if (*engine.settings.first && type == NARROW_INITIATOR_PRE_NOAUTH) {
        traffic_selector_t* selector;
        while (remote->remove_first(remote, (void**)&selector) == SUCCESS)
            selector->destroy(selector);
        remote->insert_last(remote, traffic_selector_create_from_cidr(engine.settings.first, 0, 0, 65535));
    }
    return TRUE;
}

static listener_t listener;

// ----------------------------------------- what the gateway assigns (CP)

METHOD(attribute_handler_t, handle, bool, attribute_handler_t* this, ike_sa_t* ike_sa,
    configuration_attribute_type_t type, chunk_t data)
{
    bool taken = false;
    engine.mutex->lock(engine.mutex);
    if (type == INTERNAL_IP4_DNS && data.len == 4) {
        if (!ipv4_usable(data.ptr))
            engine_event("refused", "\"what\":\"name server\"");
        else if (engine.dns_count < PLATFORM_DNS) {
            memcpy(engine.dns[engine.dns_count++], data.ptr, 4);
            taken = true;
        }
    } else if (type == INTERNAL_DNS_DOMAIN) {
        while (data.len && data.ptr[data.len - 1] == '.')
            --data.len;
        if (!name_usable((const char*)data.ptr, data.len))
            engine_event("refused", "\"what\":\"domain\"");
        else if (engine.domain_count < PLATFORM_DOMAINS) {
            // Zeros to the end: the lists are compared as they are.
            memset(engine.domains[engine.domain_count], 0, PLATFORM_DOMAIN);
            memcpy(engine.domains[engine.domain_count++], data.ptr, data.len);
            taken = true;
        }
    }
    engine.mutex->unlock(engine.mutex);
    return taken;
}

METHOD(attribute_handler_t, release_attribute, void, attribute_handler_t* this, ike_sa_t* ike_sa,
    configuration_attribute_type_t type, chunk_t data)
{
    // After a lost connection the new session has brought its own by now: one
    // copy goes, not all of them.
    engine.mutex->lock(engine.mutex);
    if (type == INTERNAL_IP4_DNS && data.len == 4) {
        for (int i = 0; i < engine.dns_count; ++i)
            if (!memcmp(engine.dns[i], data.ptr, 4)) {
                memmove(engine.dns[i], engine.dns[i + 1], (size_t)(--engine.dns_count - i) * 4);
                break;
            }
    } else if (type == INTERNAL_DNS_DOMAIN) {
        while (data.len && data.ptr[data.len - 1] == '.')
            --data.len;
        for (int i = 0; i < engine.domain_count; ++i)
            if (strlen(engine.domains[i]) == data.len && !memcmp(engine.domains[i], data.ptr, data.len)) {
                memmove(engine.domains[i], engine.domains[i + 1], (size_t)(--engine.domain_count - i) * PLATFORM_DOMAIN);
                memset(engine.domains[engine.domain_count], 0, PLATFORM_DOMAIN);
                break;
            }
    }
    engine.mutex->unlock(engine.mutex);
}

typedef struct {
    enumerator_t public;
    int next;
} wanted_t;

METHOD(enumerator_t, wanted_enumerate, bool, wanted_t* this, va_list args)
{
    static const configuration_attribute_type_t types[] = { INTERNAL_IP4_DNS, INTERNAL_DNS_DOMAIN };
    configuration_attribute_type_t* type;
    chunk_t* data;
    VA_ARGS_VGET(args, type, data);
    if (this->next >= countof(types))
        return FALSE;
    *type = types[this->next++];
    *data = chunk_empty;
    return TRUE;
}

METHOD(attribute_handler_t, create_attribute_enumerator, enumerator_t*, attribute_handler_t* this, ike_sa_t* ike_sa,
    linked_list_t* vips)
{
    wanted_t* wanted;
    INIT(wanted,
        .public = { .enumerate = enumerator_enumerate_default, .venumerate = _wanted_enumerate, .destroy = (void*)free });
    return &wanted->public;
}

static attribute_handler_t handler;

// ------------------------------------------------------------ the data path

CALLBACK(send_esp, void, void* unused, esp_packet_t* packet, bool encap)
{
    __atomic_add_fetch(&engine.esp_sent, 1, __ATOMIC_RELAXED);
    charon->sender->send_no_marker(charon->sender, (packet_t*)packet);
}
CALLBACK(receive_esp, void, void* unused, packet_t* packet)
{
    __atomic_add_fetch(&engine.esp_received, 1, __ATOMIC_RELAXED);
    ipsec->processor->queue_inbound(ipsec->processor, esp_packet_create_from_packet(packet));
}
static void remember(chunk_t packet)
{
    if (packet.len < 20)
        return;
    for (int i = 0; i < engine.known_count; ++i)
        if (!memcmp(engine.known[i], packet.ptr + 12, 4))
            return;
    if (engine.known_count < (int)countof(engine.known))
        memcpy(engine.known[engine.known_count++], packet.ptr + 12, 4);
}
CALLBACK(deliver, void, void* unused, ip_packet_t* packet)
{
    // Before the interface is there this does nothing.
    const chunk_t data = packet->get_encoding(packet);
    uint32_t size = 0;
    const probe_answer_t ours = probe_answer(&engine.probe, data.ptr, data.len, &size);
    const int64_t now = platform_clock();
    __atomic_store_n(&engine.heard_at, now, __ATOMIC_RELAXED);
    if (ours != PROBE_NONE || exchange_received(&engine.exchanges, data.ptr, data.len, now)) {
        __atomic_store_n(&engine.alone, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&engine.alone_since, 0, __ATOMIC_RELAXED);
        __atomic_store_n(&engine.answered_at, now, __ATOMIC_RELAXED);
        __atomic_add_fetch(&engine.answers, 1, __ATOMIC_RELAXED);
    }
    if (ours != PROBE_NONE) {
        engine.works = true;
        engine.got_name |= ours == PROBE_NAME;
        engine.got_ping |= ours == PROBE_PING;
        engine.got_refusal |= ours == PROBE_REFUSED;
        if (ours == PROBE_PING && size > __atomic_load_n(&engine.pinged, __ATOMIC_RELAXED))
            __atomic_store_n(&engine.pinged, size, __ATOMIC_RELAXED);
        if (engine.unsaid)
            engine_wake();
    } else if (platform_write(data.ptr, (int)data.len)) {
        __atomic_add_fetch(&engine.received, data.len, __ATOMIC_RELAXED);
        __atomic_add_fetch(&engine.received_packets, 1, __ATOMIC_RELAXED);
        remember(data);
    }
    // It proves nothing about the way there is now: it may still have come over
    // the one from the network before.
    packet->destroy(packet);
}

// With the mutex held.
static void wait_for_an_answer(void)
{
    if (engine.stage != STAGE_UP || engine.asked)
        return;
    engine.asked = true;
    engine.asked_at = platform_clock();
    engine.proving_since = 0; // that was about the network before; heard() begins anew
}

// Every change of the network passes here, noticed by ourselves or told by the
// service. The library sends something over the way that is right now (see
// "check_current_path"), and engine_tick() waits for the answer.
METHOD(kernel_listener_t, moved, bool, kernel_listener_t* this, bool address)
{
    engine.mutex->lock(engine.mutex);
    wait_for_an_answer();
    engine.mutex->unlock(engine.mutex);
    return TRUE;
}
static kernel_listener_t watcher;

static bool connect_data(plugin_t* plugin, plugin_feature_t* feature, bool on, void* data)
{
    if (on) {
        listener.child_updown = _child_updown;
        listener.child_rekey = _child_rekey;
        listener.ike_rekey = _ike_rekey;
        listener.ike_reestablish_post = _ike_reestablish_post;
        listener.ike_state_change = _ike_state_change;
        listener.message = _message;
        listener.authorize = _authorize;
        listener.alert = _alert;
        listener.narrow = _narrow;
        handler.handle = _handle;
        handler.release = _release_attribute;
        handler.create_attribute_enumerator = _create_attribute_enumerator;
        ipsec->processor->register_outbound(ipsec->processor, send_esp, NULL);
        ipsec->processor->register_inbound(ipsec->processor, deliver, NULL);
        charon->receiver->add_esp_cb(charon->receiver, receive_esp, NULL);
        charon->attributes->add_handler(charon->attributes, &handler);
        charon->bus->add_listener(charon->bus, &listener);
        watcher.roam = _moved;
        charon->kernel->add_listener(charon->kernel, &watcher);
    } else {
        charon->kernel->remove_listener(charon->kernel, &watcher);
        charon->bus->remove_listener(charon->bus, &listener);
        charon->attributes->remove_handler(charon->attributes, &handler);
        charon->receiver->del_esp_cb(charon->receiver, receive_esp);
        ipsec->processor->unregister_outbound(ipsec->processor, send_esp);
        ipsec->processor->unregister_inbound(ipsec->processor, deliver);
    }
    return TRUE;
}

// ------------------------------------------------------------- the session

// Asked for by the login method the gateway has chosen, in the middle of the
// exchange. If there is no password yet the exchange waits for it here: the
// gateway has proved who it is, so now a person may be asked.
static shared_key_t* find_secret(void* unused, shared_key_type_t type, identification_t* me, identification_t* other,
    id_match_t* match_me, id_match_t* match_other)
{
    shared_key_t* key = NULL;
    if (type != SHARED_EAP && type != SHARED_ANY)
        return NULL;
    engine.mutex->lock(engine.mutex);
    if (engine.verified && !engine.has_password && !engine.stopping && !engine.release) {
        engine_event("password", "");
        enter(STAGE_ASKING);
        engine.waited = true;
        while (!engine.has_password && !engine.stopping && !engine.release)
            engine.changed->wait(engine.changed, engine.mutex);
    }
    if (engine.verified && engine.has_password && !engine.stopping && !engine.release) {
        key = shared_key_create(SHARED_EAP, chunk_clone(chunk_from_str(engine.password)));
        // The time limits of a first login are not for a session that was up.
        if (engine.stage != STAGE_LOST && engine.stage != STAGE_UP) {
            engine.answered = false;
            enter(STAGE_LOGIN);
        }
    }
    engine.mutex->unlock(engine.mutex);
    if (key && match_me)
        *match_me = ID_MATCH_PERFECT;
    if (key && match_other)
        *match_other = ID_MATCH_PERFECT;
    return key;
}

static void add_authority(certificate_t* authority, bool own)
{
    char subject[512];
    chunk_t id;
    // Known already: the same one, and the new copy is gone.
    certificate_t* known = engine.trusted->get_cert_ref(engine.trusted, authority);
    if (known != authority) {
        known->destroy(known);
        return;
    }
    public_key_t* key = authority->get_public_key(authority);
    if (key && key->get_fingerprint(key, KEYID_PUBKEY_SHA1, &id) && id.len == HASH_SIZE_SHA1) {
        int rank = own ? 0 : 1;
        snprintf(subject, sizeof(subject), "%Y", authority->get_subject(authority));
        while (rank && rank <= (int)countof(common) && !strstr(subject, common[rank - 1]))
            ++rank;
        engine.authorities = realloc(engine.authorities, (engine.authority_count + 1) * sizeof(*engine.authorities));
        memcpy(engine.authorities[engine.authority_count].key, id.ptr, id.len);
        engine.authorities[engine.authority_count++].rank = rank;
    }
    DESTROY_IF(key);
    engine.trusted->add_cert(engine.trusted, TRUE, authority);
}

// Every certificate of a PEM file; the loader of the library stops at the first.
static int trust(const char* path)
{
    static const char begin[] = "-----BEGIN CERTIFICATE-----", end[] = "-----END CERTIFICATE-----";
    int count = 0;
    chunk_t* file = chunk_map((char*)path, FALSE);
    if (!file)
        return 0;
    char *text = strndup((char*)file->ptr, file->len), *next = text;
    chunk_unmap(file);
    while ((next = strstr(next, begin))) {
        char* last = strstr(next, end);
        if (!last)
            break;
        last += sizeof(end) - 1;
        certificate_t* authority = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509,
            BUILD_BLOB_PEM, chunk_create((u_char*)next, (size_t)(last - next)), BUILD_END);
        if (authority) {
            add_authority(authority, false);
            ++count;
        }
        next = last;
    }
    free(text);
    return count;
}

static void add_system_authority(const uint8_t* data, size_t length, bool own, void* count)
{
    certificate_t* authority = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509,
        BUILD_BLOB_ASN1_DER, chunk_create((u_char*)data, length), BUILD_END);
    if (authority) {
        add_authority(authority, own);
        ++*(int*)count;
    }
}

static void configure(void)
{
    const engine_settings_t* settings = &engine.settings;
    const uint8_t* a = settings->gateway.addresses[settings->gateway.found];
    char address[16];
    snprintf(address, sizeof(address), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    ike_cfg_create_t ike = {
        .version = IKEV2,
        .local = "%any",
        .local_port = charon->socket->get_port(charon->socket, FALSE),
        .remote = address,
        .remote_port = settings->gateway.port,
        .no_certreq = TRUE, // see ask_for_certificate()
        .fragmentation = FRAGMENTATION_YES,
    };
    peer_cfg_create_t peer = {
        .cert_policy = CERT_NEVER_SEND,
        .unique = UNIQUE_REPLACE,
        .keyingtries = 0, // after a loss; the first time engine_tick() has limits
        .rekey_time = 4 * 3600,
        .jitter_time = 600,
        .over_time = 600,
        .dpd = (uint32_t)settings->dpd,
    };
    child_cfg_create_t child = {
        .lifetime = { .time = { .life = 3960, .rekey = 3600, .jitter = 300 } },
        .mode = MODE_TUNNEL,
        .dpd_action = ACTION_START,
    };
    ike_cfg_t* ike_cfg = ike_cfg_create(&ike);
    ike_cfg->add_proposal(ike_cfg, proposal_create_default_aead(PROTO_IKE));
    ike_cfg->add_proposal(ike_cfg, proposal_create_default(PROTO_IKE));
    engine.peer = peer_cfg_create("ikev2", ike_cfg, &peer);

    // We prove a password, but only to a gateway that has proved the key of a
    // certificate; whose certificate that is, authorize() looks at.
    auth_cfg_t* auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_EAP);
    auth->add(auth, AUTH_RULE_IDENTITY, identification_create_from_string((char*)settings->user));
    auth->add(auth, AUTH_RULE_EAP_IDENTITY, identification_create_from_string((char*)settings->user));
    engine.peer->add_auth_cfg(engine.peer, auth, TRUE);
    auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PUBKEY);
    // Without a name of its own the gateway is not asked for one: many answer
    // only to the one they are configured with. Windows does the same.
    auth->add(auth, AUTH_RULE_IDENTITY, identification_create_from_string(
        *settings->identity ? (char*)settings->identity : "%any"));
    engine.peer->add_auth_cfg(engine.peer, auth, FALSE);
    engine.peer->add_virtual_ip(engine.peer, host_create_from_string("0.0.0.0", 0));

    // Ask for everything and take what the gateway narrows it down to.
    engine.child = child_cfg_create("ikev2", &child);
    engine.child->add_proposal(engine.child, proposal_create_default_aead(PROTO_ESP));
    engine.child->add_proposal(engine.child, proposal_create_default(PROTO_ESP));
    engine.child->add_traffic_selector(engine.child, TRUE, traffic_selector_create_dynamic(0, 0, 65535));
    engine.child->add_traffic_selector(engine.child, FALSE,
        traffic_selector_create_from_string(0, TS_IPV4_ADDR_RANGE, "0.0.0.0", 0, "255.255.255.255", 65535));
    engine.peer->add_child_cfg(engine.peer, engine.child->get_ref(engine.child));
}

bool engine_start(const engine_settings_t* settings)
{
    static plugin_feature_t features[] = {
        PLUGIN_CALLBACK(kernel_net_register, addresses_create),
            PLUGIN_PROVIDE(CUSTOM, "kernel-net"),
        PLUGIN_CALLBACK(kernel_ipsec_register, userland_create),
            PLUGIN_PROVIDE(CUSTOM, "kernel-ipsec"),
        PLUGIN_CALLBACK(connect_data, NULL),
            PLUGIN_PROVIDE(CUSTOM, "ikev2-data"),
                PLUGIN_DEPENDS(CUSTOM, "libcharon"),
                PLUGIN_DEPENDS(CUSTOM, "libcharon-receiver"),
    };
    engine.settings = *settings;
    // Not a file from a fixed place on the disk: whoever could write it would
    // configure a privileged process.
    if (!library_init("", "ocgui-ikev2"))
        return false;
    engine.mutex = mutex_create(MUTEX_TYPE_RECURSIVE);
    engine.changed = condvar_create(CONDVAR_TYPE_DEFAULT);
    // Ports the system chooses: 500 and 4500 may belong to its own IPsec.
    lib->settings->set_int(lib->settings, "%s.port", 0, lib->ns);
    lib->settings->set_int(lib->settings, "%s.port_nat_t", 0, lib->ns);
    // 22 seconds in all with four: 1, 1.8, 3.2, 5.8, 10.5.
    lib->settings->set_int(lib->settings, "%s.retransmit_tries", settings->tries, lib->ns);
    lib->settings->set_double(lib->settings, "%s.retransmit_timeout", 1.0, lib->ns);
    lib->settings->set_int(lib->settings, "%s.retry_initiate_interval", 5, lib->ns);
    // A login without a network behind it is of no use.
    lib->settings->set_bool(lib->settings, "%s.close_ike_on_child_failure", TRUE, lib->ns);
    // After a change of the network a gateway without MOBIKE is asked as well.
    lib->settings->set_bool(lib->settings, "%s.check_current_path", TRUE, lib->ns);
    // The firewall lets through one gateway, not the one it might send us to.
    lib->settings->set_bool(lib->settings, "%s.follow_redirects", FALSE, lib->ns);
    // patches/strongswan-6.2.0-rekey-widen.patch
    lib->settings->set_bool(lib->settings, "%s.rekey_reuse_ts", FALSE, lib->ns);
    if (!libipsec_init() || !libcharon_init())
        return false;
    engine.initialized = true;
    logger.log = _write_log;
    logger.get_level = _log_level;
    charon->bus->add_logger(charon->bus, &logger);
    lib->plugins->add_static_features(lib->plugins, "ocgui-ikev2", features, countof(features), TRUE, NULL, NULL);
    if (!charon->initialize(charon, PLUGINS)) {
        problem("internal");
        return false;
    }

    engine.trusted = mem_cred_create();
    engine.secrets = callback_cred_create_shared(find_secret, NULL);
    lib->credmgr->add_set(lib->credmgr, &engine.trusted->set);
    lib->credmgr->add_set(lib->credmgr, &engine.secrets->set);
    int count = trust(settings->authorities);
    platform_authorities(add_system_authority, &count);
    if (!count) {
        problem("no-authorities");
        return false;
    }
    platform_random((uint8_t*)&engine.probe.port, sizeof(engine.probe.port));
    engine.probe.port |= 0xc000; // where the ports for one use are
    charon->start(charon);
    configure();
    return true;
}

void engine_early_password(const char* password)
{
    snprintf(engine.password, sizeof(engine.password), "%s", password);
    engine.has_password = true;
}

void engine_password(const char* password)
{
    engine.mutex->lock(engine.mutex);
    memset(engine.password, 0, sizeof(engine.password));
    snprintf(engine.password, sizeof(engine.password), "%s", password);
    engine.has_password = true;
    engine.changed->broadcast(engine.changed);
    engine.mutex->unlock(engine.mutex);
}

void engine_connect(void)
{
    engine.mutex->lock(engine.mutex);
    engine.release = engine.answered = engine.verified = engine.waited = false;
    engine.session = 0;
    *engine.code = 0;
    enter(STAGE_HANDSHAKE);
    engine.mutex->unlock(engine.mutex);
    // Without waiting: what becomes of it is seen by the listener.
    ike_sa_t* ike_sa = charon->ike_sa_manager->checkout_by_config(charon->ike_sa_manager, engine.peer);
    if (!ike_sa) {
        problem("internal");
        engine.mutex->lock(engine.mutex);
        enter(STAGE_OVER);
        engine.mutex->unlock(engine.mutex);
        return;
    }
    engine.mutex->lock(engine.mutex);
    engine.session = ike_sa->get_unique_id(ike_sa);
    engine.mutex->unlock(engine.mutex);
    if (ike_sa->initiate(ike_sa, engine.child->get_ref(engine.child), NULL) == SUCCESS)
        charon->ike_sa_manager->checkin(charon->ike_sa_manager, ike_sa);
    else
        charon->ike_sa_manager->checkin_and_destroy(charon->ike_sa_manager, ike_sa);
}

// Ends what has not come up, without a word to a gateway that says none.
static void abandon(const char* code)
{
    if (code)
        problem(code);
    engine.mutex->lock(engine.mutex);
    const uint32_t session = engine.session;
    engine.mutex->unlock(engine.mutex);
    if (session)
        charon->controller->terminate_ike(charon->controller, session, TRUE, NULL, NULL, LEVEL_SILENT, 0);
}

// A gateway may close the part that carries the data and keep the rest, after a
// time without traffic for one. The library leaves it at that: the gateway goes
// on answering, and nothing gets through. 1: ask for another one, a moment later,
// for the library renews one by itself now and then. 2: a new login.
static int look_after_child(void)
{
    for (int i = 0; i < CHILDREN; ++i)
        if (engine.children[i].id) {
            engine.bare_since = 0;
            engine.reopened = false;
            return 0;
        }
    const int64_t now = platform_clock();
    if (!engine.bare_since)
        engine.bare_since = now;
    if (now - engine.bare_since > 3000 && !engine.reopened) {
        fprintf(stderr, "the gateway has closed the tunnel and kept the session; asking for another one\n");
        engine.reopened = true;
        return 1;
    }
    if (now - engine.bare_since < 12000)
        return 0;
    engine.bare_since = 0;
    engine.reopened = false;
    lost();
    return 2;
}

static void reopen_child(void)
{
    engine.mutex->lock(engine.mutex);
    const uint32_t session = engine.session;
    engine.mutex->unlock(engine.mutex);
    ike_sa_t* ike_sa = session ? charon->ike_sa_manager->checkout_by_id(charon->ike_sa_manager, session) : NULL;
    if (!ike_sa)
        return;
    if (ike_sa->initiate(ike_sa, engine.child->get_ref(engine.child), NULL) == DESTROY_ME)
        charon->ike_sa_manager->checkin_and_destroy(charon->ike_sa_manager, ike_sa);
    else
        charon->ike_sa_manager->checkin(charon->ike_sa_manager, ike_sa);
}

engine_stage_t engine_tick(int milliseconds)
{
    const char* code = NULL;
    bool again = false, hang_up = false, ask_gateway = false, silent = false;
    int renew = 0;
    engine.mutex->lock(engine.mutex);
    const engine_stage_t before = engine.stage;
    if (before != STAGE_OVER)
        engine.changed->timed_wait(engine.changed, engine.mutex, (u_int)milliseconds);
    const int64_t passed = platform_clock() - engine.since;
    switch (engine.stage) {
    case STAGE_HANDSHAKE:
        if (!engine.answered && passed > ANSWER_LIMIT)
            code = "silent";
        else if (passed > HANDSHAKE_LIMIT)
            code = "timeout";
        break;
    case STAGE_ASKING:
        // Gateways give up on a half-open login after 30 s or so.
        if (passed > engine.settings.hold * 1000 && !engine.release) {
            // Hang up before the gateway does. ike_state_change() goes on.
            engine.release = true;
            engine.changed->broadcast(engine.changed);
        }
        break;
    case STAGE_LOGIN:
        if (passed > LOGIN_LIMIT)
            code = "timeout";
        // This one gave up before we did, and says nothing about it. Nobody has
        // looked at the password yet: once more, from the beginning.
        else if (engine.waited && !engine.answered && !engine.release && passed > LOGIN_ANSWER)
            engine.release = hang_up = true;
        break;
    case STAGE_IDLE:
        again = engine.has_password;
        break;
    case STAGE_UP:
        // The library looks for a way for half a minute before it says so.
        // Whoever waits for the network hears of it sooner.
        if (engine.asked && !engine.quiet && platform_clock() - engine.asked_at > engine.settings.answer * 1000) {
            if (engine.unsaid)
                say_connected("connected");
            engine.quiet = true;
            engine.answered = engine.unsaid = engine.stalled = false;
            engine_event("lost", "");
        }
        silent = engine.quiet;
        renew = look_after_child();
        if (!engine.asked && !engine.bare_since) {
            ask_gateway = look_after_data();
            look_at_size();
        }
        if (engine.up_at && platform_clock() - engine.up_at > 10000) {
            write_figures("after 10 s");
            engine.up_at = 0;
        }
        break;
    case STAGE_LOST:
        silent = true;
        break;
    default: break;
    }
    engine.cut_now = silent;
    if (!silent)
        engine.no_way_since = 0;
    // Asked for once; the next tick would do it again.
    if (code)
        engine.since = platform_clock();
    const engine_stage_t stage = engine.stage;
    engine.mutex->unlock(engine.mutex);
    if (silent && stage != STAGE_OVER)
        look_at_way();
    if (renew == 1)
        reopen_child();
    else if (renew == 2)
        engine_reconnect(); // it is lost by now
    if (ask_gateway)
        charon->kernel->roam(charon->kernel, TRUE); // as after a change of the network, see moved()
    if (code || hang_up)
        abandon(code);
    if (again)
        engine_connect();
    if (silent) {
        engine.mutex->lock(engine.mutex);
        const engine_stage_t now = engine.stage;
        engine.mutex->unlock(engine.mutex);
        return now;
    }
    return stage;
}

const char* engine_code(void) { return *engine.code ? engine.code : "internal"; }

void engine_wake(void)
{
    if (!engine.mutex)
        return;
    engine.mutex->lock(engine.mutex);
    engine.changed->broadcast(engine.changed);
    engine.mutex->unlock(engine.mutex);
}

void engine_way(void)
{
    const engine_settings_t* settings = &engine.settings;
    char source[16] = "";
    way_t way;
    if (platform_way(settings->gateway.addresses[settings->gateway.found], &way))
        snprintf(source, sizeof(source), "%u.%u.%u.%u", way.source[0], way.source[1], way.source[2], way.source[3]);
    engine.mutex->lock(engine.mutex);
    const bool answered = engine.answered;
    engine.mutex->unlock(engine.mutex);
    engine_event("way", "\"index\":%u,\"source\":\"%s\",\"answered\":%s,\"reaches\":%s", *source ? way.index : 0, source, answered ? "true" : "false",
        !*source || way_holds() ? "true" : "false");
}

void engine_status(void)
{
    enumerator_t *sessions = charon->controller->create_ike_sa_enumerator(charon->controller, TRUE), *children;
    ike_sa_t* ike_sa;
    child_sa_t* child_sa;
    int count = 0;
    while (sessions->enumerate(sessions, &ike_sa)) {
        children = ike_sa->create_child_sa_enumerator(ike_sa);
        while (children->enumerate(children, &child_sa))
            count += child_sa->get_state(child_sa) == CHILD_INSTALLED;
        children->destroy(children);
    }
    sessions->destroy(sessions);
    engine_event("status", "\"children\":%d,\"received\":%llu,\"sent\":%llu,\"receivedPackets\":%llu,\"sentPackets\":%llu", count,
        (unsigned long long)__atomic_load_n(&engine.received, __ATOMIC_RELAXED), (unsigned long long)__atomic_load_n(&engine.sent, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&engine.received_packets, __ATOMIC_RELAXED),
        (unsigned long long)__atomic_load_n(&engine.sent_packets, __ATOMIC_RELAXED));
}

void engine_rekey(bool ike)
{
    enumerator_t *sessions = charon->controller->create_ike_sa_enumerator(charon->controller, TRUE), *children;
    ike_sa_t* ike_sa;
    child_sa_t* child_sa;
    while (sessions->enumerate(sessions, &ike_sa)) {
        if (ike) {
            lib->processor->queue_job(lib->processor, (job_t*)rekey_ike_sa_job_create(ike_sa->get_id(ike_sa), FALSE));
            continue;
        }
        children = ike_sa->create_child_sa_enumerator(ike_sa);
        while (children->enumerate(children, &child_sa))
            if (child_sa->get_state(child_sa) == CHILD_INSTALLED)
                lib->processor->queue_job(lib->processor,
                    (job_t*)rekey_child_sa_job_create(child_sa->get_protocol(child_sa), child_sa->get_spi(child_sa, TRUE),
                        ike_sa->get_my_host(ike_sa)));
        children->destroy(children);
    }
    sessions->destroy(sessions);
}

void engine_reconnect(void)
{
    engine.mutex->lock(engine.mutex);
    // It did not answer after the change of the network, and there is a network:
    // the gateway may have forgotten the session while the lid was closed.
    if (engine.stage == STAGE_UP && engine.quiet)
        lost();
    const bool gone = engine.stage == STAGE_LOST;
    engine.told = !gone;
    // In one step: an answer to something else that comes before moved() would
    // find nobody waiting, take "told" away, and this one would not be reported.
    wait_for_an_answer();
    engine.mutex->unlock(engine.mutex);
    if (!gone) {
        // The session is there: it sends something, over the way that is right
        // now, and moves if that is another one. The answer is reported: whoever
        // told us of the change gives the session up if nothing comes back.
        charon->kernel->roam(charon->kernel, TRUE);
        return;
    }
    // A login that waits for an answer from the network before. A new one
    // begins at once instead of after the longest of its pauses.
    engine.mutex->lock(engine.mutex);
    const uint32_t old = engine.session;
    engine.session = 0;
    engine.verified = engine.answered = false;
    engine.mutex->unlock(engine.mutex);
    if (old)
        charon->controller->terminate_ike(charon->controller, old, TRUE, NULL, NULL, LEVEL_SILENT, 0);
    ike_sa_t* ike_sa = charon->ike_sa_manager->create_new(charon->ike_sa_manager, IKEV2, TRUE);
    if (!ike_sa)
        return;
    ike_sa->set_peer_cfg(ike_sa, engine.peer);
    engine.mutex->lock(engine.mutex);
    engine.session = ike_sa->get_unique_id(ike_sa);
    engine.mutex->unlock(engine.mutex);
    charon->ike_sa_manager->checkout_new(charon->ike_sa_manager, ike_sa);
    if (ike_sa->initiate(ike_sa, engine.child->get_ref(engine.child), NULL) == SUCCESS)
        charon->ike_sa_manager->checkin(charon->ike_sa_manager, ike_sa);
    else
        charon->ike_sa_manager->checkin_and_destroy(charon->ike_sa_manager, ike_sa);
}

void engine_stop(void)
{
    char error[PLATFORM_ERROR];
    if (!engine.initialized)
        return;
    engine.mutex->lock(engine.mutex);
    engine.stopping = true;
    engine.changed->broadcast(engine.changed);
    if (engine.open)
        write_figures("in all");
    engine.mutex->unlock(engine.mutex);
    new_chapter("the end");

    // They stand between us and the gateway: without them the farewell gets
    // there. The session is over either way, and the tunnel goes a moment later.
    if (engine.no_way) {
        engine.mutex->lock(engine.mutex);
        for (size_t i = 0; i < engine.routes.count; ++i)
            platform_route(&engine.routes.items[i], false, error);
        networks_clear(&engine.routes);
        engine.mutex->unlock(engine.mutex);
    }
    // Tell the gateway, but do not wait long for a silent one.
    enumerator_t* sessions = charon->controller->create_ike_sa_enumerator(charon->controller, TRUE);
    uint32_t ids[8];
    int count = 0;
    ike_sa_t* ike_sa;
    while (sessions->enumerate(sessions, &ike_sa))
        if (count < 8)
            ids[count++] = ike_sa->get_unique_id(ike_sa);
    sessions->destroy(sessions);
    for (int i = 0; i < count; ++i)
        charon->controller->terminate_ike(charon->controller, ids[i], TRUE, controller_cb_empty, NULL, LEVEL_SILENT, 1500);
    charon->sender->flush(charon->sender);

    engine.mutex->lock(engine.mutex);
    for (size_t i = 0; i < engine.routes.count; ++i)
        platform_route(&engine.routes.items[i], false, error);
    networks_clear(&engine.routes);
    engine.mutex->unlock(engine.mutex);
    platform_wake();
    if (engine.reader)
        engine.reader->join(engine.reader);
    engine.reader = NULL;
    if (engine.open)
        platform_close();
    memset(engine.password, 0, sizeof(engine.password));
    // The library is not taken apart: the process ends now, and when a session
    // is being destroyed at that very moment ike_sa_manager_t.flush() waits for
    // it for ever.
}
