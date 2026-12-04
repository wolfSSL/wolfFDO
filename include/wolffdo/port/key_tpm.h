/* key_tpm.h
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

#ifndef WOLFFDO_PORT_KEY_TPM_H
#define WOLFFDO_PORT_KEY_TPM_H

#include <wolffdo/wolffdo.h>
#include <wolftpm/tpm2_wrap.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief TPM 2.0 key backend (wolfTPM).

    The device attestation key is an ECDSA key created inside the TPM and
    kept at a persistent handle; the DI HMAC secret is a TPM generated
    keyed-hash object at a second persistent handle, and the credential
    stores that handle as the HMAC reference; the replacement credential at
    resale gets a new object at hmacHandle + 1 (the two alternate). Neither
    secret ever leaves the TPM.
*/
typedef struct WOLFFDO_KEY_TPM {
    /*! \cond PRIVATE */
    WOLFTPM2_DEV* dev;
    WOLFTPM2_KEY* storage;        /* parent for new objects */
    WOLFTPM2_KEY  devKey;
    uint32_t      devKeyHandle;
    uint32_t      hmacHandle;
    /*! \endcond */
    int           lastRc;         /*!< wolfTPM return code of the last
                                   * failure */
    /*! \cond PRIVATE */
    WOLFTPM2_SESSION session;     /* parameter encryption, when started */
    int           sessionOn;
    /*! \endcond */
} WOLFFDO_KEY_TPM;

/*!
    \ingroup wolfFDO_Port
    \brief The TPM key callbacks, with a WOLFFDO_KEY_TPM as context.
*/
extern const WOLFFDO_KEY_CB wolfFDO_KeyTpm;

/*!
    \ingroup wolfFDO_Port
    \brief Bind the backend to an open TPM and load the device key.

    \param k the backend state
    \param dev an open wolfTPM device, kept by pointer
    \param storage the storage key new objects are created under, kept by
    pointer
    \param devKeyHandle the persistent handle of the device key
    \param hmacHandle the persistent handle of the first HMAC object

    \return WOLFFDO_SUCCESS when the device key public area was read
    \return WOLFFDO_E_NOT_FOUND when no key could be read at devKeyHandle,
    which means none is provisioned yet; the backend is still bound
    \return WOLFFDO_E_INVALID_ARG when k, dev or storage is NULL

    \sa wolfFDO_KeyTpmProvision
    \sa wolfFDO_CredTpmInit
*/
WOLFFDO_API int wolfFDO_KeyTpmInit(WOLFFDO_KEY_TPM* k, WOLFTPM2_DEV* dev,
                                   WOLFTPM2_KEY* storage,
                                   uint32_t devKeyHandle,
                                   uint32_t hmacHandle);

/*!
    \ingroup wolfFDO_Port
    \brief Create the device key for a signature type.

    For ES256 and ES384 an ECC key under storage, made persistent at
    devKeyHandle and replacing any key already there. For
    WOLFFDO_SG_HMLDSA65 (TPM 2.0 v1.85 builds of wolfTPM) a Hash-ML-DSA-65
    primary with SHA-256 pre-hash under the owner hierarchy: the same key on
    every call, loaded for this connection only, so call it at every start.

    \param k the backend, after wolfFDO_KeyTpmInit
    \param sgType WOLFFDO_SG_ES256, WOLFFDO_SG_ES384 or WOLFFDO_SG_HMLDSA65

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_UNSUPPORTED for a signature type this build cannot
    make in the TPM
    \return WOLFFDO_E_CRYPTO when the TPM refuses; lastRc holds the wolfTPM
    return code
    \return WOLFFDO_E_INVALID_ARG when k is NULL or not initialized

    \sa wolfFDO_KeyTpmPublicRaw
*/
WOLFFDO_API int wolfFDO_KeyTpmProvision(WOLFFDO_KEY_TPM* k, int32_t sgType);

/*!
    \ingroup wolfFDO_Port
    \brief The device public key in the form a verifier wants it.

    x || y for an ECC key, the encoded ML-DSA public key otherwise.

    \param k the backend with a loaded device key
    \param out receives the key
    \param outSz the size of out
    \param outLen receives the key length

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_BUFFER_SMALL when out is too small
    \return WOLFFDO_E_UNSUPPORTED for a key type other than ECC or ML-DSA
    \return WOLFFDO_E_INVALID_ARG when an argument is NULL or no device key
    is loaded

    \sa wolfFDO_KeyTpmProvision
*/
WOLFFDO_API int wolfFDO_KeyTpmPublicRaw(const WOLFFDO_KEY_TPM* k,
                                        uint8_t* out, size_t outSz,
                                        size_t* outLen);

/*!
    \ingroup wolfFDO_Port
    \brief Start an HMAC session with parameter encryption on the TPM
    connection.

    The HMAC values, the signatures and the credential NV traffic are then
    encrypted on the bus. The session sits in authorization slot 1 of the
    device and covers every backend sharing that device until it is
    stopped.

    \param k the backend, after wolfFDO_KeyTpmInit
    \param salted non-zero seeds the session through the storage key, 0
    binds no key
    \param encAlg TPM_ALG_CFB (recommended), TPM_ALG_XOR or TPM_ALG_NULL

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_CRYPTO when the TPM refuses; lastRc holds the wolfTPM
    return code
    \return WOLFFDO_E_INVALID_ARG when k is NULL or not initialized, or a
    session is already running

    \sa wolfFDO_KeyTpmSessionStop
*/
WOLFFDO_API int wolfFDO_KeyTpmSessionStart(WOLFFDO_KEY_TPM* k, int salted,
                                           int encAlg);
/*!
    \ingroup wolfFDO_Port
    \brief End the session started by wolfFDO_KeyTpmSessionStart; the TPM
    traffic is then in the clear.

    \param k the backend

    \sa wolfFDO_KeyTpmSessionStart
*/
WOLFFDO_API void wolfFDO_KeyTpmSessionStop(WOLFFDO_KEY_TPM* k);

/*!
    \ingroup wolfFDO_Port
    \brief Remove the keyed-hash object a credential references, when the
    credential is erased.

    \param k the backend
    \param ref the credential's HMAC reference
    \param refLen the length of ref

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_STORAGE when the TPM does not remove the object
    \return WOLFFDO_E_INVALID_ARG when k or ref is NULL or ref is not a TPM
    HMAC reference

    \sa wolfFDO_CredErase
*/
WOLFFDO_API int wolfFDO_KeyTpmEraseHmac(WOLFFDO_KEY_TPM* k,
                                        const uint8_t* ref, size_t refLen);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_KEY_TPM_H */
