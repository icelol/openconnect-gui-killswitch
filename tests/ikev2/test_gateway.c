// SPDX-License-Identifier: GPL-2.0-or-later
// An IKEv2 gateway for tests on one computer without any rights: the same
// library in the other role. It gives out an address and networks; there is
// nothing behind it. Settings on the command line, commands on standard input:
//   extra, close-extra   one more CHILD_SA with the networks of --extra
//   rekey                renews the first CHILD_SA
//   bye                  closes the session
#include <daemon.h>
#include <library.h>
#include <ipsec.h>
#include <attributes/attribute_provider.h>
#include <config/backend.h>
#include <credentials/sets/mem_cred.h>
#include <processing/jobs/rekey_child_sa_job.h>
#include <stdio.h>
#include <unistd.h>

#include "addresses.h"
#include "crypto.h"
#include "platform.h"
#include <pthread.h>
#include "probe.h"
#include "userland.h"

static peer_cfg_t* peer;
static child_cfg_t *net, *extra;
static const char *dns, *domain;
static bool moves; // every login gets another address
static volatile bool swallows; // a network that lets IKE through, and no data
static volatile int largest = 65535; // or no large packets of it
static bool chatter; // somebody behind it talks to the client without being asked

METHOD(backend_t, ike_cfgs, enumerator_t*, backend_t* this, host_t* me, host_t* other)
{
    return enumerator_create_single(peer->get_ike_cfg(peer), NULL);
}
METHOD(backend_t, peer_cfgs, enumerator_t*, backend_t* this, identification_t* me, identification_t* other)
{
    return enumerator_create_single(peer, NULL);
}
METHOD(backend_t, by_name, peer_cfg_t*, backend_t* this, char* name) { return NULL; }

METHOD(attribute_provider_t, acquire, host_t*, attribute_provider_t* this, linked_list_t* pools, ike_sa_t* ike_sa, host_t* requested)
{
    static int last = 6;
    char address[16];
    if (requested->get_family(requested) != AF_INET)
        return NULL;
    if (moves || last == 6)
        ++last;
    snprintf(address, sizeof(address), "10.77.0.%d", last);
    return host_create_from_string(address, 0);
}
METHOD(attribute_provider_t, give_back, bool, attribute_provider_t* this, linked_list_t* pools, host_t* address, ike_sa_t* ike_sa)
{
    return TRUE;
}

typedef struct {
    enumerator_t public;
    int next;
    host_t* server;
} attributes_t;
METHOD(enumerator_t, attributes_enumerate, bool, attributes_t* this, va_list args)
{
    configuration_attribute_type_t* type;
    chunk_t* data;
    VA_ARGS_VGET(args, type, data);
    if (this->next == 0 && ++this->next && dns) {
        this->server = host_create_from_string((char*)dns, 0);
        *type = INTERNAL_IP4_DNS;
        *data = this->server->get_address(this->server);
        return TRUE;
    }
    if (this->next == 1 && ++this->next && domain) {
        *type = INTERNAL_DNS_DOMAIN;
        *data = chunk_from_str((char*)domain);
        return TRUE;
    }
    return FALSE;
}
METHOD(enumerator_t, attributes_destroy, void, attributes_t* this)
{
    DESTROY_IF(this->server);
    free(this);
}
METHOD(attribute_provider_t, attributes, enumerator_t*, attribute_provider_t* this, linked_list_t* pools, ike_sa_t* ike_sa,
    linked_list_t* vips)
{
    attributes_t* list;
    INIT(list, .public = { .enumerate = enumerator_enumerate_default, .venumerate = _attributes_enumerate, .destroy = _attributes_destroy });
    return &list->public;
}

static child_cfg_t* child(const char* name, char* networks)
{
    child_cfg_create_t data = { .lifetime = { .time = { .life = 3960, .rekey = 0 } }, .mode = MODE_TUNNEL };
    child_cfg_t* result = child_cfg_create((char*)name, &data);
    result->add_proposal(result, proposal_create_default_aead(PROTO_ESP));
    result->add_proposal(result, proposal_create_default(PROTO_ESP));
    for (char* one = strtok(networks, ","); one; one = strtok(NULL, ","))
        result->add_traffic_selector(result, TRUE, traffic_selector_create_from_cidr(one, 0, 0, 65535));
    result->add_traffic_selector(result, FALSE, traffic_selector_create_dynamic(0, 0, 65535));
    return result;
}

// There is nothing behind this gateway. With "--echo" every packet goes back to
// where it came from, and a ping becomes its answer.
CALLBACK(send_esp, void, void* unused, esp_packet_t* packet, bool encap)
{
    charon->sender->send_no_marker(charon->sender, (packet_t*)packet);
}
CALLBACK(receive_esp, void, void* unused, packet_t* packet)
{
    if (swallows || packet->get_data(packet).len > (size_t)largest) {
        packet->destroy(packet);
        return;
    }
    ipsec->processor->queue_inbound(ipsec->processor, esp_packet_create_from_packet(packet));
}
CALLBACK(echo, void, void* unused, ip_packet_t* packet)
{
    const chunk_t data = chunk_clone(packet->get_encoding(packet));
    packet->destroy(packet);
    uint8_t *ip = data.ptr, *inside = ip + (ip[0] & 15) * 4, swap[4];
    const bool first = !(((ip[6] & 31) << 8) | ip[7]); // of a packet in pieces only the first has a header inside
    memcpy(swap, ip + 12, 4);
    memcpy(ip + 12, ip + 16, 4);
    memcpy(ip + 16, swap, 4);
    if (first && ip[9] == 1 && inside + 8 <= ip + data.len && inside[0] == 8) {
        uint32_t sum = ((uint32_t)inside[2] << 8 | inside[3]) + 0x0800;
        sum = (sum & 0xffff) + (sum >> 16);
        inside[0] = 0;
        inside[2] = (uint8_t)(sum >> 8);
        inside[3] = (uint8_t)sum;
    } else if (first && ip[9] == 17 && inside + 8 <= ip + data.len) {
        memcpy(swap, inside, 2);
        memcpy(inside, inside + 2, 2);
        memcpy(inside + 2, swap, 2);
    }
    ip_packet_t* back = ip_packet_create(data);
    if (back)
        ipsec->processor->queue_outbound(ipsec->processor, back);
}

static bool one_session(bool (*what)(ike_sa_t* ike_sa))
{
    enumerator_t* sessions = charon->controller->create_ike_sa_enumerator(charon->controller, TRUE);
    ike_sa_t* ike_sa;
    uint32_t id = 0;
    while (sessions->enumerate(sessions, &ike_sa))
        // The youngest: an older one may belong to a client that is long gone.
        if (ike_sa->get_state(ike_sa) == IKE_ESTABLISHED && ike_sa->get_unique_id(ike_sa) > id)
            id = ike_sa->get_unique_id(ike_sa);
    sessions->destroy(sessions);
    ike_sa = id ? charon->ike_sa_manager->checkout_by_id(charon->ike_sa_manager, id) : NULL;
    if (!ike_sa)
        return FALSE;
    const bool done = what(ike_sa);
    charon->ike_sa_manager->checkin(charon->ike_sa_manager, ike_sa);
    return done;
}
// What it is about may still be on its way.
static void with_session(bool (*what)(ike_sa_t* ike_sa))
{
    for (int i = 0; i < 40 && !one_session(what); ++i)
        usleep(50000);
}
static bool open_extra(ike_sa_t* ike_sa) { return ike_sa->initiate(ike_sa, extra->get_ref(extra), NULL) == SUCCESS; }
static bool child_of(ike_sa_t* ike_sa, const char* name, bool renew)
{
    enumerator_t* children = ike_sa->create_child_sa_enumerator(ike_sa);
    child_sa_t* child_sa;
    uint32_t spi = 0;
    while (children->enumerate(children, &child_sa))
        if (streq(child_sa->get_name(child_sa), name) && child_sa->get_state(child_sa) == CHILD_INSTALLED)
            spi = child_sa->get_spi(child_sa, TRUE);
    children->destroy(children);
    if (spi && renew)
        ike_sa->rekey_child_sa(ike_sa, PROTO_ESP, spi);
    else if (spi)
        ike_sa->delete_child_sa(ike_sa, PROTO_ESP, spi, FALSE);
    return spi != 0;
}
static bool close_net(ike_sa_t* ike_sa) { return child_of(ike_sa, "net", FALSE); }
static bool close_extra(ike_sa_t* ike_sa) { return child_of(ike_sa, "extra", FALSE); }
static bool renew(ike_sa_t* ike_sa) { return child_of(ike_sa, "net", TRUE); }
static bool bye(ike_sa_t* ike_sa) { ike_sa->delete(ike_sa, FALSE); return TRUE; }

// A computer of the office that wants something from whoever had this address
// before: nobody has asked it anything.
static void* talk(void* unused)
{
    probe_t stranger = { { 192, 0, 2, 99 }, 4242, 0 };
    const uint8_t client[4] = { 10, 77, 0, 7 };
    uint8_t packet[PROBE_SIZE];
    for (;;) {
        const size_t length = probe_ping(&stranger, packet, client, 84, 64);
        ip_packet_t* ip = ip_packet_create(chunk_clone(chunk_create(packet, length)));
        if (ip)
            ipsec->processor->queue_outbound(ipsec->processor, ip);
        usleep(200000);
    }
    return NULL;
}

static backend_t backend;
static attribute_provider_t provider;

int main(int argc, char** argv)
{
    char *cert = "", *key = "", *user = "", *password = "", *id = "", *networks = "", *more = "203.0.113.0/24", *proposal = NULL, line[64];
    int port = 0, nat_port = 0, half_open = 30, login_lasts = 0;
    bool answers = false;
    static plugin_feature_t features[] = {
        PLUGIN_CALLBACK(kernel_net_register, addresses_create), PLUGIN_PROVIDE(CUSTOM, "kernel-net"),
        PLUGIN_CALLBACK(kernel_ipsec_register, userland_create), PLUGIN_PROVIDE(CUSTOM, "kernel-ipsec"),
    };
    for (int i = 1; i + 1 < argc; i += 2) {
        char *name = argv[i], *value = argv[i + 1];
        if (streq(name, "--port")) port = atoi(value);
        else if (streq(name, "--cert")) cert = value;
        else if (streq(name, "--key")) key = value;
        else if (streq(name, "--id")) id = value;
        else if (streq(name, "--user")) user = value;
        else if (streq(name, "--password")) password = value;
        else if (streq(name, "--networks")) networks = value;
        else if (streq(name, "--extra")) more = value;
        else if (streq(name, "--dns")) dns = value;
        else if (streq(name, "--domain")) domain = value;
        else if (streq(name, "--half-open")) half_open = atoi(value);
        else if (streq(name, "--moves")) moves = true;
        else if (streq(name, "--swallows")) swallows = true;
        else if (streq(name, "--chatter")) chatter = true;
        else if (streq(name, "--largest")) largest = atoi(value);
        else if (streq(name, "--login-lasts")) login_lasts = atoi(value);
        else if (streq(name, "--proposal")) proposal = value;
        else if (streq(name, "--nat-port")) nat_port = atoi(value);
        else if (streq(name, "--echo")) answers = true;
    }
    FILE* said = fdopen(dup(1), "w"); // the library logs to standard output
    dup2(2, 1);
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!said || !crypto_confine() || !library_init("", "test-gateway"))
        return 2;
    // The engine speaks to the second one, as it would to 4500.
    lib->settings->set_int(lib->settings, "%s.port", port, lib->ns);
    lib->settings->set_int(lib->settings, "%s.port_nat_t", nat_port ? nat_port : port + 1, lib->ns);
    lib->settings->set_int(lib->settings, "%s.half_open_timeout", half_open, lib->ns);
    // On a rekey the networks it has now, as gateways before 6.0.2 do.
    lib->settings->set_bool(lib->settings, "%s.rekey_reuse_ts", FALSE, lib->ns);
    if (!libipsec_init() || !libcharon_init())
        return 2;
    level_t levels[DBG_MAX];
    for (int i = 0; i < DBG_MAX; ++i)
        levels[i] = 1;
    charon->set_default_loggers(charon, levels, TRUE);
    charon->load_loggers(charon);
    lib->plugins->add_static_features(lib->plugins, "test-gateway", features, countof(features), TRUE, NULL, NULL);
    if (!charon->initialize(charon, PLUGINS))
        return 2;

    if (answers) {
        ipsec->processor->register_outbound(ipsec->processor, send_esp, NULL);
        ipsec->processor->register_inbound(ipsec->processor, echo, NULL);
        charon->receiver->add_esp_cb(charon->receiver, receive_esp, NULL);
    }

    mem_cred_t* credentials = mem_cred_create();
    lib->credmgr->add_set(lib->credmgr, &credentials->set);
    certificate_t* own = lib->creds->create(lib->creds, CRED_CERTIFICATE, CERT_X509, BUILD_FROM_FILE, cert, BUILD_END);
    private_key_t* secret = lib->creds->create(lib->creds, CRED_PRIVATE_KEY, KEY_ANY, BUILD_FROM_FILE, key, BUILD_END);
    if (!own || !secret)
        return 2;
    own = credentials->add_cert_ref(credentials, TRUE, own);
    credentials->add_key(credentials, secret);
    credentials->add_shared(credentials, shared_key_create(SHARED_EAP, chunk_clone(chunk_from_str(password))),
        identification_create_from_string(user), NULL);

    ike_cfg_create_t ike = { .version = IKEV2, .local = "%any", .local_port = (uint16_t)port, .remote = "%any", .remote_port = 500,
        .fragmentation = FRAGMENTATION_YES };
    peer_cfg_create_t settings = { .cert_policy = CERT_SEND_IF_ASKED, .unique = UNIQUE_REPLACE, .keyingtries = 1,
        .reauth_time = (uint32_t)login_lasts };
    ike_cfg_t* ike_cfg = ike_cfg_create(&ike);
    if (proposal)
        ike_cfg->add_proposal(ike_cfg, proposal_create_from_string(PROTO_IKE, proposal));
    else
        ike_cfg->add_proposal(ike_cfg, proposal_create_default_aead(PROTO_IKE));
    peer = peer_cfg_create("test", ike_cfg, &settings);
    auth_cfg_t* auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_PUBKEY);
    auth->add(auth, AUTH_RULE_IDENTITY, *id ? identification_create_from_string(id) : own->get_subject(own)->clone(own->get_subject(own)));
    auth->add(auth, AUTH_RULE_SUBJECT_CERT, own->get_ref(own));
    peer->add_auth_cfg(peer, auth, TRUE);
    auth = auth_cfg_create();
    auth->add(auth, AUTH_RULE_AUTH_CLASS, AUTH_CLASS_EAP);
    auth->add(auth, AUTH_RULE_EAP_TYPE, EAP_MSCHAPV2);
    auth->add(auth, AUTH_RULE_EAP_IDENTITY, identification_create_from_string("%any"));
    auth->add(auth, AUTH_RULE_IDENTITY, identification_create_from_string("%any"));
    peer->add_auth_cfg(peer, auth, FALSE);
    peer->add_pool(peer, "clients");
    net = child("net", strdup(networks));
    extra = child("extra", strdup(more));
    peer->add_child_cfg(peer, net);
    peer->add_child_cfg(peer, extra);
    backend.create_ike_cfg_enumerator = _ike_cfgs;
    backend.create_peer_cfg_enumerator = _peer_cfgs;
    backend.get_peer_cfg_by_name = _by_name;
    charon->backends->add_backend(charon->backends, &backend);
    provider.acquire_address = _acquire;
    provider.release_address = _give_back;
    provider.create_attribute_enumerator = _attributes;
    charon->attributes->add_provider(charon->attributes, &provider);
    charon->start(charon);
    pthread_t talker;
    if (chatter)
        pthread_create(&talker, NULL, talk, NULL);
    fputs("ready\n", said);
    fflush(said);
    while (fgets(line, sizeof(line), stdin)) {
        if (strpfx(line, "extra")) with_session(open_extra);
        else if (strpfx(line, "close-net")) with_session(close_net);
        else if (strpfx(line, "close-extra")) with_session(close_extra);
        else if (strpfx(line, "rekey")) with_session(renew);
        else if (strpfx(line, "bye")) with_session(bye);
        else if (strpfx(line, "swallow")) swallows = true;
        else if (strpfx(line, "let-through")) swallows = false;
    }
    _Exit(0);
}
