// SPDX-License-Identifier: GPL-2.0-or-later
// IPsec in this process: strongSwan's libipsec in place of the one of the system.
#pragma once
#include <kernel/kernel_ipsec.h>

kernel_ipsec_t* userland_create(void);
