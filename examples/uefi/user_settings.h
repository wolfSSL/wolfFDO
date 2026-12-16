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

/* wolfCrypt, wolfCOSE and wolfFDO configuration for the UEFI agent: the
 * minimal device profile of config/user_settings_cortexm.h (ES256,
 * ECDH256, A128GCM, no heap), entropy from EFI_RNG_PROTOCOL or RDRAND,
 * the DI certificate request and both FDO 1.1 and 2.0. */

#ifndef WOLFFDO_UEFI_USER_SETTINGS_H
#define WOLFFDO_UEFI_USER_SETTINGS_H

#define CUSTOM_RAND_GENERATE_SEED uefi_rand_seed
#ifndef WOLFSSL_TYPES_DEFINED
    int uefi_rand_seed(unsigned char* out, unsigned int sz);
#endif
#define WOLFSSL_GENSEED_FORTEST_UNUSED

#define WOLFFDO_CORTEXM_CSR

/* no C library ctype tables */
#define CTYPE_USER
#define XTOLOWER(c) ((((c) >= 'A') && ((c) <= 'Z')) ? ((c) + 0x20) : (c))
#define XTOUPPER(c) ((((c) >= 'a') && ((c) <= 'z')) ? ((c) - 0x20) : (c))

#include "user_settings_cortexm.h"

#endif /* WOLFFDO_UEFI_USER_SETTINGS_H */
