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

/* The Cortex-M footprint build: the shared Cortex-M profile with the knobs
 * of the size Makefile (WOLFFDO_SIZE_ES384, _DELEGATE, _CSR, _NOSHA384)
 * mapped onto it. The entropy source is a stub; a port supplies
 * CUSTOM_RAND_GENERATE_SEED from its TRNG. */

#ifndef WOLFFDO_SIZE_USER_SETTINGS_H
#define WOLFFDO_SIZE_USER_SETTINGS_H

#define CUSTOM_RAND_GENERATE_SEED wolffdo_size_seed
#ifndef WOLFSSL_TYPES_DEFINED
    int wolffdo_size_seed(unsigned char* out, unsigned int sz);
#endif

/* the reference application registers fdo.download only */
#define WOLFFDO_NO_UPLOAD
#define WOLFFDO_NO_WGET
#define WOLFFDO_NO_COMMAND

#ifdef WOLFFDO_SIZE_ES384
    #define WOLFFDO_ES384
#endif
#ifdef WOLFFDO_SIZE_DELEGATE
    #define WOLFFDO_CORTEXM_DELEGATE
#endif
#ifdef WOLFFDO_SIZE_CSR
    #define WOLFFDO_CORTEXM_CSR
#endif
#ifdef WOLFFDO_SIZE_NOSHA384
    #define WOLFFDO_NO_SHA384
#endif

#include "user_settings_cortexm.h"

#endif /* WOLFFDO_SIZE_USER_SETTINGS_H */
