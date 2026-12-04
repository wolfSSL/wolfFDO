/* key_sw.h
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

#ifndef WOLFFDO_PORT_KEY_SW_H
#define WOLFFDO_PORT_KEY_SW_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Software key backend.

    The HMAC secret is kept in the clear inside the credential and the
    device key is a wolfCrypt ecc_key in memory. For development; a
    production device uses the TPM backend.
*/
typedef struct WOLFFDO_KEY_SW {
    /*! \cond PRIVATE */
    WC_RNG*  rng;
    ecc_key* devKey;
    /*! \endcond */
} WOLFFDO_KEY_SW;

/*!
    \ingroup wolfFDO_Port
    \brief The software key callbacks, with a WOLFFDO_KEY_SW as context.
*/
extern const WOLFFDO_KEY_CB wolfFDO_KeySw;

/*!
    \ingroup wolfFDO_Port
    \brief Set up the software key backend.

    \param k the backend state
    \param rng the random number generator, kept by pointer
    \param devKey the device attestation key, generated and kept by the
    application (examples/common.c stores it in a file), kept by pointer;
    NULL is allowed for DI-only use and makes sign fail

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when k or rng is NULL

    \sa wolfFDO_KeyTpmInit
*/
WOLFFDO_API int wolfFDO_KeySwInit(WOLFFDO_KEY_SW* k, WC_RNG* rng,
                                  ecc_key* devKey);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_KEY_SW_H */
