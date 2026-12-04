/* cred_tpm.h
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

#ifndef WOLFFDO_PORT_CRED_TPM_H
#define WOLFFDO_PORT_CRED_TPM_H

#include <wolffdo/wolffdo.h>
#include <wolftpm/tpm2_wrap.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Credential store in two TPM NV indices.

    Slot 0 and slot 1 are each sized for one serialized credential image
    (WOLFFDO_CRED_MAX_SZ). The indices are created under the owner
    hierarchy with an empty auth value on first write; use two free owner
    indices, 0x01800100 and 0x01800101 in the fdo_tpm example.
*/
typedef struct WOLFFDO_CRED_TPM {
    /*! \cond PRIVATE */
    WOLFTPM2_DEV* dev;
    uint32_t      nvIndex[2];
    /*! \endcond */
    int           lastRc;         /*!< wolfTPM return code of the last
                                   * failure */
} WOLFFDO_CRED_TPM;

/*!
    \ingroup wolfFDO_Port
    \brief The TPM NV store callbacks, with a WOLFFDO_CRED_TPM as context.
*/
extern const WOLFFDO_CRED_CB wolfFDO_CredTpm;

/*!
    \ingroup wolfFDO_Port
    \brief Set up a TPM NV credential store.

    \param c the store state
    \param dev an open wolfTPM device, kept by pointer
    \param nvIndexA the NV index of slot 0
    \param nvIndexB the NV index of slot 1

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when c or dev is NULL

    \sa wolfFDO_KeyTpmInit
    \sa wolfFDO_CredLoad
*/
WOLFFDO_API int wolfFDO_CredTpmInit(WOLFFDO_CRED_TPM* c, WOLFTPM2_DEV* dev,
                                    uint32_t nvIndexA, uint32_t nvIndexB);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CRED_TPM_H */
