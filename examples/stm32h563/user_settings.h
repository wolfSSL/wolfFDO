/* user_settings.h
 *
 * Copyright (C) 2026 wolfSSL Inc.
 *
 * This file is part of wolfFDO.
 *
 * wolfFDO is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfFDO is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, see <https://www.gnu.org/licenses/>.
 */

/* wolfCrypt, wolfCOSE and wolfFDO configuration for the NUCLEO-H563ZI
 * agent: the shared Cortex-M profile with entropy straight from the RNG
 * peripheral, the DI certificate request, FDO 2.0 only and no delegation. */

#ifndef WOLFFDO_H5_USER_SETTINGS_H
#define WOLFFDO_H5_USER_SETTINGS_H

#define CUSTOM_RAND_GENERATE_SEED board_rand_block
#ifndef WOLFSSL_TYPES_DEFINED
    int board_rand_block(unsigned char* out, unsigned int sz);
#endif
#define WOLFSSL_GENSEED_FORTEST_UNUSED

#define WOLFFDO_CORTEXM_CSR
#define WOLFFDO_NO_PROTO_11

#include "user_settings_cortexm.h"

#endif /* WOLFFDO_H5_USER_SETTINGS_H */
