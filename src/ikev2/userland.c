// SPDX-License-Identifier: GPL-2.0-or-later
#include <daemon.h>
#include <ipsec.h>

#include "addresses.h"
#include "userland.h"

static void expired(uint8_t protocol, uint32_t spi, host_t* dst, bool hard)
{
    charon->kernel->expire(charon->kernel, protocol, spi, dst, hard);
}
static void acquired(uint32_t reqid) { }
static ipsec_event_listener_t ipsec_events = { .expire = expired, .acquire = acquired };

METHOD(kernel_ipsec_t, ipsec_features, kernel_feature_t, kernel_ipsec_t* this)
{
    return KERNEL_ESP_V3_TFC | KERNEL_REQUIRE_UDP_ENCAPSULATION | KERNEL_SA_USE_TIME;
}
METHOD(kernel_ipsec_t, get_spi, status_t, kernel_ipsec_t* this, host_t* src, host_t* dst, uint8_t protocol, uint32_t* spi)
{
    return ipsec->sas->get_spi(ipsec->sas, src, dst, protocol, spi);
}
METHOD(kernel_ipsec_t, get_cpi, status_t, kernel_ipsec_t* this, host_t* src, host_t* dst, uint16_t* cpi)
{
    return NOT_SUPPORTED;
}
METHOD(kernel_ipsec_t, add_sa, status_t, kernel_ipsec_t* this, kernel_ipsec_sa_id_t* id, kernel_ipsec_add_sa_t* data)
{
    return ipsec->sas->add_sa(ipsec->sas, id->src, id->dst, id->spi, id->proto, data->reqid, id->mark, data->tfc,
        data->lifetime, data->enc_alg, data->enc_key, data->int_alg, data->int_key, data->mode, data->ipcomp, data->cpi,
        data->initiator, data->encap, data->esn, data->inbound, data->update);
}
// Another address of ours: the connection moves along, without a new login.
METHOD(kernel_ipsec_t, update_sa, status_t, kernel_ipsec_t* this, kernel_ipsec_sa_id_t* id, kernel_ipsec_update_sa_t* data)
{
    if (!data->new_encap)
        return NOT_SUPPORTED;
    return ipsec->sas->update_sa(ipsec->sas, id->spi, id->proto, data->cpi, id->src, id->dst, data->new_src, data->new_dst,
        data->encap, data->new_encap, id->mark);
}
METHOD(kernel_ipsec_t, query_sa, status_t, kernel_ipsec_t* this, kernel_ipsec_sa_id_t* id, kernel_ipsec_query_sa_t* data,
    uint64_t* bytes, uint64_t* packets, time_t* time)
{
    return ipsec->sas->query_sa(ipsec->sas, id->src, id->dst, id->spi, id->proto, id->mark, bytes, packets, time);
}
METHOD(kernel_ipsec_t, del_sa, status_t, kernel_ipsec_t* this, kernel_ipsec_sa_id_t* id, kernel_ipsec_del_sa_t* data)
{
    return ipsec->sas->del_sa(ipsec->sas, id->src, id->dst, id->spi, id->proto, data->cpi, id->mark);
}
METHOD(kernel_ipsec_t, flush_sas, status_t, kernel_ipsec_t* this) { return ipsec->sas->flush_sas(ipsec->sas); }
METHOD(kernel_ipsec_t, add_policy, status_t, kernel_ipsec_t* this, kernel_ipsec_policy_id_t* id,
    kernel_ipsec_manage_policy_t* data)
{
    return ipsec->policies->add_policy(ipsec->policies, data->src, data->dst, id->src_ts, id->dst_ts, id->dir, data->type,
        data->sa, id->mark, data->prio);
}
METHOD(kernel_ipsec_t, query_policy, status_t, kernel_ipsec_t* this, kernel_ipsec_policy_id_t* id,
    kernel_ipsec_query_policy_t* data, time_t* use_time)
{
    return NOT_SUPPORTED;
}
METHOD(kernel_ipsec_t, del_policy, status_t, kernel_ipsec_t* this, kernel_ipsec_policy_id_t* id,
    kernel_ipsec_manage_policy_t* data)
{
    return ipsec->policies->del_policy(ipsec->policies, data->src, data->dst, id->src_ts, id->dst_ts, id->dir, data->type,
        data->sa, id->mark, data->prio);
}
METHOD(kernel_ipsec_t, flush_policies, status_t, kernel_ipsec_t* this)
{
    return ipsec->policies->flush_policies(ipsec->policies);
}
METHOD(kernel_ipsec_t, bypass_socket, bool, kernel_ipsec_t* this, int fd, int family)
{
    addresses_add_socket(fd);
    return TRUE;
}
METHOD(kernel_ipsec_t, enable_udp_decap, bool, kernel_ipsec_t* this, int fd, int family, uint16_t port) { return TRUE; }
METHOD(kernel_ipsec_t, destroy_ipsec, void, kernel_ipsec_t* this)
{
    ipsec->events->unregister_listener(ipsec->events, &ipsec_events);
    free(this);
}

kernel_ipsec_t* userland_create(void)
{
    kernel_ipsec_t* this;
    INIT(this,
        .get_features = _ipsec_features, .get_spi = _get_spi, .get_cpi = _get_cpi, .add_sa = _add_sa,
        .update_sa = _update_sa, .query_sa = _query_sa, .del_sa = _del_sa, .flush_sas = _flush_sas,
        .add_policy = _add_policy, .query_policy = _query_policy, .del_policy = _del_policy,
        .flush_policies = _flush_policies, .bypass_socket = _bypass_socket, .enable_udp_decap = _enable_udp_decap,
        .destroy = _destroy_ipsec);
    ipsec->events->register_listener(ipsec->events, &ipsec_events);
    return this;
}
