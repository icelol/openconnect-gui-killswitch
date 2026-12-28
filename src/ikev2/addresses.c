// SPDX-License-Identifier: GPL-2.0-or-later
#include <daemon.h>
#include <library.h>
#include <collections/linked_list.h>
#include <processing/jobs/callback_job.h>
#include <threading/mutex.h>

#include "addresses.h"
#include "platform.h"

enum { ADDRESSES = 64, SOCKETS = 4, SETTLE = 300 };

typedef struct {
    kernel_net_t public;
    mutex_t* mutex;
    bool announced; // a change is on its way to the sessions
    int sockets[SOCKETS];
    int socket_count;
    uint32_t through; // the interface the sockets use
} addresses_t;

static addresses_t* addresses;

static way_t* local_addresses(int* count)
{
    way_t* list = calloc(ADDRESSES, sizeof(*list));
    *count = platform_addresses(list, ADDRESSES);
    return list;
}

static void lead(uint32_t index)
{
    addresses->mutex->lock(addresses->mutex);
    if (index && index != addresses->through) {
        bool all = true;
        for (int i = 0; i < addresses->socket_count; ++i)
            if (!platform_send_through(addresses->sockets[i], index)) {
                DBG1(DBG_NET, "a socket could not be bound to interface %u", index);
                all = false;
            }
        addresses->through = all ? index : 0; // or it is tried again the next time
    }
    addresses->mutex->unlock(addresses->mutex);
}

METHOD(kernel_net_t, get_source_addr, host_t*, addresses_t* this, host_t* dest, host_t* src)
{
    way_t way;
    if (dest->get_family(dest) != AF_INET || !platform_way(dest->get_address(dest).ptr, &way))
        return NULL;
    lead(way.index);
    return host_create_from_chunk(AF_INET, chunk_create(way.source, 4), 0);
}

METHOD(kernel_net_t, get_nexthop, host_t*, addresses_t* this, host_t* dest, int prefix, host_t* src, char** iface)
{
    way_t way;
    if (dest->get_family(dest) != AF_INET || !platform_way(dest->get_address(dest).ptr, &way))
        return NULL;
    if (iface)
        *iface = strdup(way.name);
    // On the same link the next one is the destination itself.
    if (!memcmp(way.next_hop, "\0\0\0\0", 4))
        return dest->clone(dest);
    return host_create_from_chunk(AF_INET, chunk_create(way.next_hop, 4), 0);
}

METHOD(kernel_net_t, get_interface_name, bool, addresses_t* this, host_t* ip, char** name)
{
    int count;
    bool found = FALSE;
    if (ip->get_family(ip) != AF_INET)
        return FALSE;
    way_t* list = local_addresses(&count);
    for (int i = 0; i < count && !found; ++i)
        if (!memcmp(list[i].source, ip->get_address(ip).ptr, 4)) {
            if (name)
                *name = strdup(list[i].name);
            found = TRUE;
        }
    free(list);
    // By name it is asked for only to put the assigned address there, and that
    // goes to our own tunnel (add_ip). The network may have changed during the
    // login: then the address is none of ours any more, and the login still good.
    if (!found && name) {
        *name = strdup("");
        found = TRUE;
    }
    return found;
}

static void destroy_hosts(void* hosts)
{
    ((linked_list_t*)hosts)->destroy_offset(hosts, offsetof(host_t, destroy));
}

METHOD(kernel_net_t, create_address_enumerator, enumerator_t*, addresses_t* this, kernel_address_type_t which)
{
    linked_list_t* hosts = linked_list_create();
    int count;
    way_t* list = local_addresses(&count);
    if (which & ADDR_TYPE_REGULAR)
        for (int i = 0; i < count; ++i)
            hosts->insert_last(hosts, host_create_from_chunk(AF_INET, chunk_create(list[i].source, 4), 0));
    free(list);
    return enumerator_create_cleaner(hosts->create_enumerator(hosts), destroy_hosts, hosts);
}

METHOD(kernel_net_t, get_features, kernel_feature_t, addresses_t* this) { return 0; }
// The tunnel is ours, and so are its address and its routes (engine.c).
METHOD(kernel_net_t, add_ip, status_t, addresses_t* this, host_t* vip, int prefix, char* interface) { return SUCCESS; }
METHOD(kernel_net_t, del_ip, status_t, addresses_t* this, host_t* vip, int prefix, bool wait) { return SUCCESS; }
METHOD(kernel_net_t, add_route, status_t, addresses_t* this, chunk_t dst, uint8_t length, host_t* gateway, host_t* src, char* name,
    bool pass) { return NOT_SUPPORTED; }
METHOD(kernel_net_t, del_route, status_t, addresses_t* this, chunk_t dst, uint8_t length, host_t* gateway, host_t* src, char* name,
    bool pass) { return NOT_SUPPORTED; }

CALLBACK(announce, job_requeue_t, void* unused)
{
    if (addresses) {
        addresses->mutex->lock(addresses->mutex);
        addresses->announced = FALSE;
        addresses->mutex->unlock(addresses->mutex);
        charon->kernel->roam(charon->kernel, TRUE);
    }
    return JOB_REQUEUE_NONE;
}

// One change of the network is a dozen calls. They are one event for the
// sessions, a moment after the first: by then the new address is there.
static void network_changed(void)
{
    addresses->mutex->lock(addresses->mutex);
    const bool first = !addresses->announced;
    addresses->announced = TRUE;
    addresses->mutex->unlock(addresses->mutex);
    if (first)
        lib->scheduler->schedule_job_ms(lib->scheduler, (job_t*)callback_job_create(announce, NULL, NULL, NULL), SETTLE);
}

METHOD(kernel_net_t, destroy, void, addresses_t* this)
{
    platform_unwatch();
    addresses = NULL;
    this->mutex->destroy(this->mutex);
    free(this);
}

void addresses_add_socket(int fd)
{
    if (!addresses)
        return;
    addresses->mutex->lock(addresses->mutex);
    bool known = FALSE;
    for (int i = 0; i < addresses->socket_count; ++i)
        known |= addresses->sockets[i] == fd;
    if (!known && addresses->socket_count < SOCKETS)
        addresses->sockets[addresses->socket_count++] = fd;
    addresses->through = 0;
    addresses->mutex->unlock(addresses->mutex);
}

kernel_net_t* addresses_create(void)
{
    INIT(addresses,
        .public = {
            .get_features = _get_features,
            .get_source_addr = _get_source_addr,
            .get_nexthop = _get_nexthop,
            .get_interface = _get_interface_name,
            .create_address_enumerator = _create_address_enumerator,
            .add_ip = _add_ip,
            .del_ip = _del_ip,
            .add_route = _add_route,
            .del_route = _del_route,
            .destroy = _destroy,
        },
        .mutex = mutex_create(MUTEX_TYPE_DEFAULT));
    if (!platform_watch(network_changed))
        DBG1(DBG_KNL, "changes of the network will not be noticed");
    return &addresses->public;
}
