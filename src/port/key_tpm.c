/* key_tpm.c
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

#include <string.h>
#ifdef WOLFFDO_DEBUG
#include <stdio.h>
#endif
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/key_tpm.h>

#ifdef WOLFFDO_DEBUG
#define TPM_TRACE(op, rc) \
    fprintf(stderr, "key_tpm: %s rc %d (%s)\n", op, rc, TPM2_GetRCString(rc))
#else
#define TPM_TRACE(op, rc) do { (void)(rc); } while (0)
#endif

#define TPM_HMAC_REF_SZ   4u
#define TPM_HMAC_CHUNK_SZ 512u

static TPM_ALG_ID tpm_hash_alg(int32_t hmacType)
{
    return (hmacType == WOLFFDO_HMAC_SHA384) ? TPM_ALG_SHA384 : TPM_ALG_SHA256;
}

static uint32_t ref_handle(const uint8_t* ref)
{
    return ((uint32_t)ref[0] << 24) | ((uint32_t)ref[1] << 16) |
           ((uint32_t)ref[2] << 8) | (uint32_t)ref[3];
}

static int is_transient(uint32_t handle)
{
    return (handle & 0xFF000000u) == TRANSIENT_FIRST;
}

/* Make a freshly created object persistent at handle, evicting any
 * previous occupant, and drop the transient copy. */
static int persist(WOLFFDO_KEY_TPM* k, WOLFTPM2_KEY* key, uint32_t handle)
{
    WOLFTPM2_KEY old;
    int rc;

    memset(&old, 0, sizeof(old));
    old.handle.hndl = handle;
    (void)wolfTPM2_NVDeleteKey(k->dev, TPM_RH_OWNER, &old);
    rc = wolfTPM2_NVStoreKey(k->dev, TPM_RH_OWNER, key, handle);
    if ((rc == 0) && is_transient(key->handle.hndl)) {
        rc = wolfTPM2_UnloadHandle(k->dev, &key->handle);
    }
    if (rc == 0) {
        key->handle.hndl = handle;
    }
    return rc;
}

static int tpm_hmac_gen(void* ctx, int32_t hmacType, const uint8_t* oldRef,
                        size_t oldRefLen, uint8_t* ref, size_t refSz,
                        size_t* refLen)
{
    WOLFFDO_KEY_TPM* k = (WOLFFDO_KEY_TPM*)ctx;
    WOLFTPM2_KEY key;
    TPMT_PUBLIC tpl;
    uint32_t handle;
    int rc = -1;

    if ((k != NULL) && (k->dev != NULL) && (k->storage != NULL) &&
        (refSz >= TPM_HMAC_REF_SZ)) {
        /* two handles alternate so the credential in use keeps its object
         * until the replacement is committed */
        handle = k->hmacHandle;
        if ((oldRef != NULL) && (oldRefLen == TPM_HMAC_REF_SZ) &&
            (ref_handle(oldRef) == handle)) {
            handle = k->hmacHandle + 1u;
        }
        memset(&key, 0, sizeof(key));
        rc = wolfTPM2_GetKeyTemplate_KeyedHash(&tpl, tpm_hash_alg(hmacType),
                                               1, 0);
        if (rc == 0) {
            /* the TPM draws the secret; it is bound to this TPM and parent */
            tpl.objectAttributes |= TPMA_OBJECT_sensitiveDataOrigin |
                                    TPMA_OBJECT_fixedTPM |
                                    TPMA_OBJECT_fixedParent;
            rc = wolfTPM2_CreateAndLoadKey(k->dev, &key, &k->storage->handle,
                                           &tpl, NULL, 0);
        }
        if (rc == 0) {
            rc = persist(k, &key, handle);
        }
        k->lastRc = rc;
        if (rc == 0) {
            ref[0] = (uint8_t)(handle >> 24);
            ref[1] = (uint8_t)(handle >> 16);
            ref[2] = (uint8_t)(handle >> 8);
            ref[3] = (uint8_t)handle;
            *refLen = TPM_HMAC_REF_SZ;
        }
    }
    return (rc == 0) ? 0 : -1;
}

static int tpm_hmac(void* ctx, int32_t hmacType, const uint8_t* ref,
                    size_t refLen, const uint8_t* data, size_t len,
                    WOLFFDO_HASH* out)
{
    WOLFFDO_KEY_TPM* k = (WOLFFDO_KEY_TPM*)ctx;
    WOLFTPM2_HMAC hmac;
    word32 digestSz;
    size_t off = 0u;
    size_t n;
    int rc = -1;

    if ((k != NULL) && (k->dev != NULL) && (ref != NULL) &&
        (refLen == TPM_HMAC_REF_SZ) && (out != NULL)) {
        memset(&hmac, 0, sizeof(hmac));
        hmac.key.handle.hndl = ref_handle(ref);
        hmac.hmacKeyLoaded = 1;
        hmac.hmacKeyKeep = 1;
        rc = wolfTPM2_HmacStart(k->dev, &hmac, NULL, tpm_hash_alg(hmacType),
                                NULL, 0, NULL, 0);
        while ((rc == 0) && (off < len)) {
            n = len - off;
            if (n > TPM_HMAC_CHUNK_SZ) {
                n = TPM_HMAC_CHUNK_SZ;
            }
            rc = wolfTPM2_HmacUpdate(k->dev, &hmac, data + off, (word32)n);
            off += n;
        }
        if (rc == 0) {
            digestSz = (word32)sizeof(out->val);
            rc = wolfTPM2_HmacFinish(k->dev, &hmac, out->val, &digestSz);
        }
        k->lastRc = rc;
        TPM_TRACE("hmac", rc);
        if (rc == 0) {
            out->type = hmacType;
            out->len = digestSz;
        }
    }
    return (rc == 0) ? 0 : -1;
}

static int tpm_sign(void* ctx, int32_t alg, const uint8_t* tbs, size_t tbsSz,
                    uint8_t* sig, size_t sigSz, size_t* sigLen)
{
    WOLFFDO_KEY_TPM* k = (WOLFFDO_KEY_TPM*)ctx;
    TPM_ALG_ID hashAlg;
    int sz;
    int rc = -1;

    if ((k == NULL) || (k->dev == NULL) || (k->devKey.handle.hndl == 0u) ||
        (sigSz > 0x7FFFFFFFu)) {
        return -1;
    }
    sz = (int)sigSz;
    if ((alg == WOLFFDO_SG_ES256) || (alg == WOLFFDO_SG_ES384)) {
        hashAlg = (alg == WOLFFDO_SG_ES384) ? TPM_ALG_SHA384 : TPM_ALG_SHA256;
        rc = wolfTPM2_SignHashScheme(k->dev, &k->devKey, tbs, (int)tbsSz, sig,
                                     &sz, TPM_ALG_ECDSA, hashAlg);
    }
#ifdef WOLFTPM_MLDSA_SIGN
    else if (alg == WOLFFDO_SG_HMLDSA65) {
        /* tbs is the SHA-256 pre-hash; the TPM forms the HashML-DSA message
         * with an empty context */
        rc = wolfTPM2_SignDigest(k->dev, &k->devKey, tbs, (int)tbsSz, NULL, 0,
                                 sig, &sz);
    }
#endif
    else {
        return -1;
    }
    k->lastRc = rc;
    TPM_TRACE("sign", rc);
    if (rc == 0) {
        *sigLen = (size_t)sz;
    }
    return (rc == 0) ? 0 : -1;
}

const WOLFFDO_KEY_CB wolfFDO_KeyTpm = { tpm_hmac_gen, tpm_hmac, tpm_sign };

int wolfFDO_KeyTpmInit(WOLFFDO_KEY_TPM* k, WOLFTPM2_DEV* dev,
                       WOLFTPM2_KEY* storage, uint32_t devKeyHandle,
                       uint32_t hmacHandle)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((k != NULL) && (dev != NULL) && (storage != NULL)) {
        memset(k, 0, sizeof(*k));
        k->dev = dev;
        k->storage = storage;
        k->devKeyHandle = devKeyHandle;
        k->hmacHandle = hmacHandle;
        if (wolfTPM2_ReadPublicKey(dev, &k->devKey, devKeyHandle) == 0) {
            ret = WOLFFDO_SUCCESS;
        }
        else {
            memset(&k->devKey, 0, sizeof(k->devKey));
            ret = WOLFFDO_E_NOT_FOUND;
        }
    }
    return ret;
}

int wolfFDO_KeyTpmSessionStart(WOLFFDO_KEY_TPM* k, int salted, int encAlg)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    TPMA_SESSION attr = TPMA_SESSION_continueSession;
    int rc;

    if ((k != NULL) && (k->dev != NULL) && (k->storage != NULL) &&
        !k->sessionOn) {
        memset(&k->session, 0, sizeof(k->session));
        rc = wolfTPM2_StartSession(k->dev, &k->session,
                                   salted ? k->storage : NULL, NULL,
                                   TPM_SE_HMAC, encAlg);
        if (encAlg != TPM_ALG_NULL) {
            attr |= TPMA_SESSION_decrypt | TPMA_SESSION_encrypt;
        }
        if (rc == 0) {
            rc = wolfTPM2_SetAuthSession(k->dev, 1, &k->session, attr);
            if (rc != 0) {
                (void)wolfTPM2_UnloadHandle(k->dev, &k->session.handle);
            }
        }
        k->lastRc = rc;
        TPM_TRACE("session", rc);
        k->sessionOn = (rc == 0);
        ret = (rc == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    }
    return ret;
}

void wolfFDO_KeyTpmSessionStop(WOLFFDO_KEY_TPM* k)
{
    if ((k != NULL) && (k->dev != NULL) && k->sessionOn) {
        (void)wolfTPM2_UnsetAuth(k->dev, 1);
        (void)wolfTPM2_UnloadHandle(k->dev, &k->session.handle);
        k->sessionOn = 0;
    }
}

/* The public template for the device key of a profile; -1 when the
 * profile is not one this build can provision. */
static int dev_key_template(int32_t sgType, TPMT_PUBLIC* tpl)
{
    TPMA_OBJECT attrs = TPMA_OBJECT_sensitiveDataOrigin |
                        TPMA_OBJECT_userWithAuth | TPMA_OBJECT_sign |
                        TPMA_OBJECT_noDA | TPMA_OBJECT_fixedTPM |
                        TPMA_OBJECT_fixedParent;
    int rc = -1;

    if ((sgType == WOLFFDO_SG_ES256) || (sgType == WOLFFDO_SG_ES384)) {
        TPM_ECC_CURVE curve = (sgType == WOLFFDO_SG_ES384) ? TPM_ECC_NIST_P384
                                                           : TPM_ECC_NIST_P256;
        rc = wolfTPM2_GetKeyTemplate_ECC(tpl, attrs, curve, TPM_ALG_ECDSA);
        if ((rc == 0) && (curve == TPM_ECC_NIST_P384)) {
            /* the template fixes SHA-256; a P-384 key signs SHA-384 digests
             * (the CSR and the ES384 attestation) */
            tpl->parameters.eccDetail.scheme.details.ecdsa.hashAlg =
                TPM_ALG_SHA384;
        }
    }
#ifdef WOLFTPM_HASH_MLDSA
    else if (sgType == WOLFFDO_SG_HMLDSA65) {
        rc = wolfTPM2_GetKeyTemplate_HASH_MLDSA(tpl, attrs, TPM_MLDSA_65,
                                                TPM_ALG_SHA256);
    }
#endif
    return rc;
}

int wolfFDO_KeyTpmPublicRaw(const WOLFFDO_KEY_TPM* k, uint8_t* out,
                            size_t outSz, size_t* outLen)
{
    const TPMT_PUBLIC* pub;
    size_t n;

    if ((k == NULL) || (out == NULL) || (outLen == NULL) ||
        (k->devKey.handle.hndl == 0u)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    pub = &k->devKey.pub.publicArea;
    if (pub->type == TPM_ALG_ECC) {
        n = (size_t)pub->unique.ecc.x.size + (size_t)pub->unique.ecc.y.size;
        if (outSz < n) {
            return WOLFFDO_E_BUFFER_SMALL;
        }
        memcpy(out, pub->unique.ecc.x.buffer, pub->unique.ecc.x.size);
        memcpy(out + pub->unique.ecc.x.size, pub->unique.ecc.y.buffer,
               pub->unique.ecc.y.size);
    }
#ifdef WOLFTPM_PQC
    else if ((pub->type == TPM_ALG_HASH_MLDSA) || (pub->type == TPM_ALG_MLDSA)) {
        n = pub->unique.mldsa.size;
        if (outSz < n) {
            return WOLFFDO_E_BUFFER_SMALL;
        }
        memcpy(out, pub->unique.mldsa.buffer, n);
    }
#endif
    else {
        return WOLFFDO_E_UNSUPPORTED;
    }
    *outLen = n;
    return WOLFFDO_SUCCESS;
}

int wolfFDO_KeyTpmProvision(WOLFFDO_KEY_TPM* k, int32_t sgType)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    TPMT_PUBLIC tpl;
    int rc;

    if ((k != NULL) && (k->dev != NULL) && (k->storage != NULL)) {
        rc = dev_key_template(sgType, &tpl);
        if (rc == -1) {
            return WOLFFDO_E_UNSUPPORTED;
        }
#ifdef WOLFTPM_HASH_MLDSA
        if ((rc == 0) && (sgType == WOLFFDO_SG_HMLDSA65)) {
            /* a primary under the owner hierarchy: the same key every time
             * from the hierarchy seed, loaded transiently for this
             * connection and never made persistent, which is the only form
             * the TPM 2.0 v1.85 parts tested sign with */
            memset(&k->devKey, 0, sizeof(k->devKey));
            rc = wolfTPM2_CreatePrimaryKey(k->dev, &k->devKey, TPM_RH_OWNER,
                                           &tpl, NULL, 0);
            k->lastRc = rc;
            return (rc == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
        }
#endif
        if (rc == 0) {
            memset(&k->devKey, 0, sizeof(k->devKey));
            rc = wolfTPM2_CreateAndLoadKey(k->dev, &k->devKey,
                                           &k->storage->handle, &tpl, NULL, 0);
        }
        if (rc == 0) {
            rc = persist(k, &k->devKey, k->devKeyHandle);
        }
        k->lastRc = rc;
        ret = (rc == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    }
    return ret;
}

int wolfFDO_KeyTpmEraseHmac(WOLFFDO_KEY_TPM* k, const uint8_t* ref,
                            size_t refLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFTPM2_KEY key;

    if ((k != NULL) && (k->dev != NULL) && (ref != NULL) &&
        (refLen == TPM_HMAC_REF_SZ)) {
        memset(&key, 0, sizeof(key));
        key.handle.hndl = ref_handle(ref);
        ret = (wolfTPM2_NVDeleteKey(k->dev, TPM_RH_OWNER, &key) == 0)
                  ? WOLFFDO_SUCCESS : WOLFFDO_E_STORAGE;
    }
    return ret;
}
