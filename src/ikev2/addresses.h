// SPDX-License-Identifier: GPL-2.0-or-later
// What strongSwan asks a system about its addresses and routes, answered
// without the tunnel. It replaces the plugins kernel-iph and kernel-pfroute:
// the first gives up on a computer with many adapters and cannot install a
// virtual address, both would answer "through the tunnel" once it is up.
#pragma once
#include <kernel/kernel_net.h>

kernel_net_t* addresses_create(void);
// A socket of the engine: it leaves through the interface the gateway is
// reached by, now and after every change.
void addresses_add_socket(int fd);
