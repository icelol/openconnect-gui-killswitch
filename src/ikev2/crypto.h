// SPDX-License-Identifier: GPL-2.0-or-later
#pragma once
#include <stdbool.h>

// Call before anything uses OpenSSL. Its configuration file is not read, and its
// modules come only from the folder of this program: both paths are built into
// the library and may be writable by others on this computer.
// MD4 and DES, which MSCHAPv2 is made of, live in the module "legacy".
bool crypto_confine(void);
