/* fdo_cose.c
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
#include "fdo_internal.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#ifndef NO_RSA
#include <wolfssl/wolfcrypt/hash.h>
#endif

#define COSE_TAG_SIGN1 18u
/* DER of two P-384 integers */
#define ECDSA_DER_MAX  128u

int wolfFDO_DomainAadEncode(const char* tag, uint8_t* out, size_t outSz,
                            size_t* outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;

    if ((tag != NULL) && (out != NULL) && (outLen != NULL)) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, out, outSz));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 1u));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx,
                                                     (const uint8_t*)tag,
                                                     strlen(tag)));
        }
        if (ret == WOLFFDO_SUCCESS) {
            *outLen = ctx.idx;
        }
    }
    return ret;
}

int wolfFDO_DevKeyInit(WOLFCOSE_KEY* key, int32_t sgType,
                       const WOLFFDO_KEY_CB* cb, void* cbCtx)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int known = (sgType == WOLFFDO_SG_ES256) || (sgType == WOLFFDO_SG_ES384);

#ifdef WOLFFDO_HAVE_MLDSA
    known = known || (sgType == WOLFFDO_SG_HMLDSA65);
#endif
    if ((key != NULL) && (cb != NULL) && (cb->sign != NULL) && known) {
        if (wc_CoseKey_Init(key) != WOLFCOSE_SUCCESS) {
            ret = WOLFFDO_E_CRYPTO;
        }
        else {
            if (sgType == WOLFFDO_SG_HMLDSA65) {
                key->kty = WOLFCOSE_KTY_AKP;
            }
            else {
                key->kty = WOLFCOSE_KTY_EC2;
                key->crv = (sgType == WOLFFDO_SG_ES384) ? WOLFCOSE_CRV_P384
                                                        : WOLFCOSE_CRV_P256;
            }
            if (wc_CoseKey_SetExtSigner(key, cb->sign, cbCtx) !=
                    WOLFCOSE_SUCCESS) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                ret = WOLFFDO_SUCCESS;
            }
        }
    }
    return ret;
}

/* Open a tagged or untagged COSE_Sign1: the decoder stops after the
 * protected header, which is returned. */
static int sign1_open(const uint8_t* in, size_t inLen, WOLFCOSE_CBOR_CTX* ctx,
                      const uint8_t** prot, size_t* protLen)
{
    int ret;
    uint64_t tag = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(ctx, in, inLen));
    if ((ret == WOLFFDO_SUCCESS) && (inLen > 0u) &&
        ((in[0] & 0xE0u) == 0xC0u)) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTag(ctx, &tag));
        if ((ret == WOLFFDO_SUCCESS) && (tag != COSE_TAG_SIGN1)) {
            ret = WOLFFDO_E_CBOR;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(ctx, 4u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, prot, protLen));
    }
    return ret;
}

int wolfFDO_Sign1Payload(const uint8_t* in, size_t inLen,
                         const uint8_t** payload, size_t* payloadLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* p = NULL;
    size_t pLen = 0u;

    if ((in != NULL) && (payload != NULL) && (payloadLen != NULL)) {
        ret = sign1_open(in, inLen, &ctx, &p, &pLen);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, payload,
                                                     payloadLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &p, &pLen));
        }
        if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != ctx.bufSz)) {
            ret = WOLFFDO_E_CBOR;
        }
    }
    return ret;
}

/* COSE Sig_structure for Signature1, RFC 9052 section 4.4 */
int wolfFDO_SigStructure(const uint8_t* prot, size_t protLen,
                         const uint8_t* aad, size_t aadLen,
                         const uint8_t* payload, size_t payloadLen,
                         uint8_t* out, size_t outSz, size_t* outLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, out, outSz));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx,
                                                 (const uint8_t*)"Signature1",
                                                 10u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, prot, protLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, aad, aadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        *outLen = ctx.idx;
    }
    return ret;
}

/* The four parts of a tagged or untagged COSE_Sign1, nothing after them. */
static int sign1_parts(const uint8_t* in, size_t inLen, const uint8_t** prot,
                       size_t* protLen, const uint8_t** payload,
                       size_t* payloadLen, const uint8_t** sig, size_t* sigLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;

    ret = sign1_open(in, inLen, &ctx, prot, protLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, sig, sigLen));
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != ctx.bufSz)) {
        ret = WOLFFDO_E_CBOR;
    }
    return ret;
}

/* alg from a protected header {1: alg, ...}: required; crit is refused
 * since no extension is understood; anything else is skipped. */
static int sign1_alg(const uint8_t* prot, size_t protLen, int32_t* alg)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    size_t count = 0u;
    size_t i;
    WOLFCOSE_CBOR_LABEL label;
    int64_t v = 0;
    int haveAlg = 0;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, prot, protLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeMapStart(&ctx, &count));
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeLabel(&ctx, &label));
        if (ret != WOLFFDO_SUCCESS) {
            break;
        }
        if (wc_CBOR_LabelIsInt(&label, WOLFCOSE_HDR_ALG)) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(&ctx, &v));
            haveAlg = 1;
        }
        else if (wc_CBOR_LabelIsInt(&label, WOLFCOSE_HDR_CRIT)) {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
        }
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        (!haveAlg || (v < INT32_MIN) || (v > INT32_MAX))) {
        ret = WOLFFDO_E_CBOR;
    }
    if (ret == WOLFFDO_SUCCESS) {
        *alg = (int32_t)v;
    }
    return ret;
}

/* A byte string into the running hash: its header, then the bytes. */
static int hash_bstr(WOLFFDO_HASH_CTX* hc, const uint8_t* data, size_t len)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t head[8];

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, head, sizeof(head)));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborBstrHead(&ctx, len);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashUpdate(hc, head, ctx.idx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashUpdate(hc, data, len);
    }
    return ret;
}

int wolfFDO_SigStructureHash(int32_t hashType, const uint8_t* prot,
                             size_t protLen, const uint8_t* aad, size_t aadLen,
                             const uint8_t* payload, size_t payloadLen,
                             uint8_t* digest, size_t digestSz,
                             size_t* digestLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFFDO_HASH_CTX hc;
    WOLFFDO_HASH h;
    /* array(4), "Signature1" */
    static const uint8_t head[12] = { 0x84, 0x6A, 'S', 'i', 'g', 'n', 'a', 't',
                                      'u', 'r', 'e', '1' };

    if ((prot != NULL) && (payload != NULL) && (digest != NULL)) {
        ret = wolfFDO_HashInit(&hc, hashType);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashUpdate(&hc, head, sizeof(head));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = hash_bstr(&hc, prot, protLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = hash_bstr(&hc, aad, aadLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = hash_bstr(&hc, payload, payloadLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashFinal(&hc, &h);
        }
        if ((ret == WOLFFDO_SUCCESS) && (h.len > digestSz)) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(digest, h.val, h.len);
            if (digestLen != NULL) {
                *digestLen = h.len;
            }
        }
    }
    return ret;
}

/* Walk a COSE_Sign1 to its unprotected map. */
static int sign1_unprotected(const uint8_t* in, size_t inLen,
                             WOLFCOSE_CBOR_CTX* ctx, size_t* count)
{
    int ret;
    const uint8_t* p = NULL;
    size_t pLen = 0u;

    ret = sign1_open(in, inLen, ctx, &p, &pLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeMapStart(ctx, count));
    }
    return ret;
}

int wolfFDO_Sign1Unprotected(const uint8_t* in, size_t inLen, int64_t label,
                             const uint8_t** val, size_t* valLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    size_t count = 0u;
    size_t i;
    int64_t key = 0;
    int found = 0;

    if ((in != NULL) && (val != NULL) && (valLen != NULL)) {
        ret = sign1_unprotected(in, inLen, &ctx, &count);
        for (i = 0u; (ret == WOLFFDO_SUCCESS) && !found && (i < count); i++) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(&ctx, &key));
            if (ret == WOLFFDO_SUCCESS) {
                if (key == label) {
                    ret = wolfFDO_CborErr(wc_CBOR_SkipItem(&ctx, val, valLen));
                    found = 1;
                }
                else {
                    ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
                }
            }
        }
        if ((ret == WOLFFDO_SUCCESS) && !found) {
            ret = WOLFFDO_E_NOT_FOUND;
        }
    }
    return ret;
}

int wolfFDO_Sign1Build(const WOLFFDO_KEY_CB* key, void* keyCtx, int32_t alg,
                       const uint8_t* payload, size_t payloadLen,
                       const uint8_t* aad, size_t aadLen,
                       const uint8_t* unprot, size_t unprotLen,
                       uint8_t* scratch, size_t scratchSz, uint8_t* out,
                       size_t outSz, size_t* outLen)
{
    if ((key == NULL) || (key->sign == NULL)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    return wolfFDO_Sign1BuildCb(key->sign, keyCtx, alg, payload, payloadLen,
                                aad, aadLen, unprot, unprotLen, scratch,
                                scratchSz, out, outSz, outLen);
}

int wolfFDO_Sign1BuildCb(WOLFCOSE_SIGN_CB sign, void* signCtx, int32_t alg,
                         const uint8_t* payload, size_t payloadLen,
                         const uint8_t* aad, size_t aadLen,
                         const uint8_t* unprot, size_t unprotLen,
                         uint8_t* scratch, size_t scratchSz, uint8_t* out,
                         size_t outSz, size_t* outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t digest[64];
    size_t digestLen = 0u;
    uint8_t prot[8];
    size_t protLen = 0u;
    size_t sigLen = 0u;
    size_t sigSz;
    int32_t hashType;

    (void)scratch;
    (void)scratchSz;
    if ((sign == NULL) || (payload == NULL) || (out == NULL) ||
        (outLen == NULL)) {
        return ret;
    }
    if (alg == WOLFFDO_SG_ES256) {
        hashType = WOLFFDO_HASH_SHA256;
        sigSz = 64u;
    }
    else if (alg == WOLFFDO_SG_ES384) {
        hashType = WOLFFDO_HASH_SHA384;
        sigSz = 96u;
    }
#ifdef WOLFFDO_HAVE_MLDSA
    else if (alg == WOLFFDO_SG_HMLDSA65) {
        /* the HashML-DSA pre-hash */
        hashType = WOLFFDO_HASH_SHA256;
        sigSz = WOLFFDO_HMLDSA65_SIG_SZ;
    }
#endif
    else {
        return WOLFFDO_E_UNSUPPORTED;
    }
    /* protected = {1: alg} */
    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, prot, sizeof(prot)));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeMapStart(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx, alg));
        protLen = ctx.idx;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_SigStructureHash(hashType, prot, protLen, aad, aadLen,
                                       payload, payloadLen, digest,
                                       sizeof(digest), &digestLen);
    }
    /* 18([protected, unprotected, payload, signature]), the signature
     * written in place behind its header */
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, out, outSz));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTag(&ctx, COSE_TAG_SIGN1));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, prot, protLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (unprot != NULL) {
            ret = wolfFDO_CborEncodeRaw(&ctx, unprot, unprotLen);
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeMapStart(&ctx, 0u));
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborBstrHead(&ctx, sigSz);
    }
    if ((ret == WOLFFDO_SUCCESS) && ((outSz - ctx.idx) < sigSz)) {
        ret = WOLFFDO_E_BUFFER_SMALL;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if ((sign(signCtx, alg, digest, digestLen, out + ctx.idx, sigSz,
                  &sigLen) != 0) || (sigLen != sigSz)) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        *outLen = ctx.idx + sigLen;
    }
    return ret;
}

#ifndef NO_RSA

int wolfFDO_Sign1VerifyRsa(RsaKey* key, const uint8_t* in, size_t inLen,
                           const uint8_t* aad, size_t aadLen, uint8_t* scratch,
                           size_t scratchSz, int32_t* alg)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    const uint8_t* protBytes = NULL;
    size_t protLen = 0u;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* sig = NULL;
    size_t sigLen = 0u;
    uint8_t digest[64];
    size_t digestLen = 0u;
    int32_t hashType = 0;
    int pss = 0;
    uint8_t* sigCopy;
    uint8_t* expect;
    byte* out = NULL;
    int n;

    if ((key != NULL) && (in != NULL) && (scratch != NULL) && (alg != NULL)) {
        ret = sign1_parts(in, inLen, &protBytes, &protLen, &payload,
                          &payloadLen, &sig, &sigLen);
        if (ret == WOLFFDO_SUCCESS) {
            ret = sign1_alg(protBytes, protLen, alg);
        }
        if (ret == WOLFFDO_SUCCESS) {
            switch (*alg) {
                case WOLFFDO_SG_RS256:
                    hashType = WOLFFDO_HASH_SHA256;
                    break;
                case WOLFFDO_SG_RS384:
                    hashType = WOLFFDO_HASH_SHA384;
                    break;
                case WOLFFDO_SG_PS256:
                    hashType = WOLFFDO_HASH_SHA256;
                    pss = 1;
                    break;
                case WOLFFDO_SG_PS384:
                    hashType = WOLFFDO_HASH_SHA384;
                    pss = 1;
                    break;
                default:
                    ret = WOLFFDO_E_UNSUPPORTED;
                    break;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((sigLen > WOLFFDO_RSA_MAX_SZ) || (sigLen == 0u) ||
             (scratchSz < (sigLen + 128u)))) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_SigStructureHash(hashType, protBytes, protLen, aad,
                                           aadLen, payload, payloadLen,
                                           digest, sizeof(digest),
                                           &digestLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* the signature is verified in place from a copy */
            sigCopy = scratch;
            expect = scratch + sigLen;
            memcpy(sigCopy, sig, sigLen);
            if (pss) {
                n = wc_RsaPSS_VerifyCheckInline(sigCopy, (word32)sigLen, &out,
                        digest, (word32)digestLen,
                        (hashType == WOLFFDO_HASH_SHA384) ? WC_HASH_TYPE_SHA384
                                                          : WC_HASH_TYPE_SHA256,
                        (hashType == WOLFFDO_HASH_SHA384) ? WC_MGF1SHA384
                                                          : WC_MGF1SHA256,
                        key);
                ret = (n > 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
            }
            else {
                word32 expectLen;
                expectLen = wc_EncodeSignature(expect, digest,
                        (word32)digestLen,
                        wc_HashGetOID((hashType == WOLFFDO_HASH_SHA384)
                                          ? WC_HASH_TYPE_SHA384
                                          : WC_HASH_TYPE_SHA256));
                n = wc_RsaSSL_VerifyInline(sigCopy, (word32)sigLen, &out, key);
                if ((expectLen == 0u) || (n <= 0) ||
                    ((word32)n != expectLen) ||
                    (memcmp(out, expect, expectLen) != 0)) {
                    ret = WOLFFDO_E_CRYPTO;
                }
            }
        }
    }
    return ret;
}

#endif /* !NO_RSA */

static int crv_for_pktype(uint8_t pkType, int32_t* crv)
{
    int ret = WOLFFDO_SUCCESS;

    if (pkType == WOLFFDO_PK_SECP256R1) {
        *crv = WOLFCOSE_CRV_P256;
    }
    else if (pkType == WOLFFDO_PK_SECP384R1) {
        *crv = WOLFCOSE_CRV_P384;
    }
    else {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    return ret;
}

int wolfFDO_PkTypeIsRsa(uint8_t pkType)
{
    return (pkType == WOLFFDO_PK_RSA2048RESTR) ||
           (pkType == WOLFFDO_PK_RSAPKCS) || (pkType == WOLFFDO_PK_RSAPSS);
}

void wolfFDO_VerifyKeyFree(WOLFFDO_VERIFY_KEY* vk)
{
    if (vk != NULL) {
        if (vk->kind == 1) {
            wc_ecc_free(&vk->u.ecc);
        }
#ifndef NO_RSA
        else if (vk->kind == 2) {
            wc_FreeRsaKey(&vk->u.rsa);
        }
#endif
        vk->kind = 0;
    }
}

int wolfFDO_VerifyKeyLoad(const WOLFFDO_PUBKEY* pk, WOLFFDO_VERIFY_KEY* vk)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    word32 idx = 0u;

    if ((pk == NULL) || (vk == NULL)) {
        return ret;
    }
    wolfFDO_VerifyKeyFree(vk);
    if (pk->pkEnc != WOLFFDO_PKENC_X509) {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    else if (wolfFDO_PkTypeIsRsa(pk->pkType)) {
#ifndef NO_RSA
        ret = (wc_InitRsaKey(&vk->u.rsa, NULL) == 0) ? WOLFFDO_SUCCESS
                                                   : WOLFFDO_E_CRYPTO;
        if (ret == WOLFFDO_SUCCESS) {
            vk->kind = 2;
            if (wc_RsaPublicKeyDecode(pk->body, &idx, &vk->u.rsa,
                                      (word32)pk->bodyLen) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else if (wc_RsaEncryptSize(&vk->u.rsa) < 256) {
                /* RSA2048RESTR is the smallest Owner key the spec allows */
                ret = WOLFFDO_E_UNSUPPORTED;
            }
        }
#else
        ret = WOLFFDO_E_UNSUPPORTED;
#endif
    }
    else {
        ret = crv_for_pktype(pk->pkType, &vk->crv);
        if ((ret == WOLFFDO_SUCCESS) && (wc_ecc_init(&vk->u.ecc) != 0)) {
            ret = WOLFFDO_E_CRYPTO;
        }
        if (ret == WOLFFDO_SUCCESS) {
            vk->kind = 1;
            if (wc_EccPublicKeyDecode(pk->body, &idx, &vk->u.ecc,
                                      (word32)pk->bodyLen) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        vk->pkType = pk->pkType;
    }
    else {
        wolfFDO_VerifyKeyFree(vk);
    }
    return ret;
}

/* ECDSA over the streamed Sig_structure digest: the protected alg must be
 * the ES* of the key's curve and the signature r || s of its size. */
static int sign1_verify_ecc(WOLFFDO_VERIFY_KEY* vk, const uint8_t* in,
                            size_t inLen, const uint8_t* aad, size_t aadLen)
{
    int ret;
    const uint8_t* prot = NULL;
    size_t protLen = 0u;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* sig = NULL;
    size_t sigLen = 0u;
    uint8_t digest[64];
    size_t digestLen = 0u;
    uint8_t der[ECDSA_DER_MAX];
    word32 derLen = (word32)sizeof(der);
    int32_t alg = 0;
    int32_t hashType;
    size_t coord;
    int stat = 0;

    ret = sign1_parts(in, inLen, &prot, &protLen, &payload, &payloadLen,
                      &sig, &sigLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = sign1_alg(prot, protLen, &alg);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if ((alg == WOLFFDO_SG_ES256) && (vk->crv == WOLFCOSE_CRV_P256)) {
            hashType = WOLFFDO_HASH_SHA256;
            coord = 32u;
        }
        else if ((alg == WOLFFDO_SG_ES384) && (vk->crv == WOLFCOSE_CRV_P384)) {
            hashType = WOLFFDO_HASH_SHA384;
            coord = 48u;
        }
        else {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (sigLen != (2u * coord))) {
        ret = WOLFFDO_E_CRYPTO;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_SigStructureHash(hashType, prot, protLen, aad, aadLen,
                                       payload, payloadLen, digest,
                                       sizeof(digest), &digestLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if ((wc_ecc_rs_raw_to_sig(sig, (word32)coord, sig + coord,
                                  (word32)coord, der, &derLen) != 0) ||
            (wc_ecc_verify_hash(der, derLen, digest, (word32)digestLen, &stat,
                                &vk->u.ecc) != 0) || (stat != 1)) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    return ret;
}

int wolfFDO_Sign1VerifyKey(WOLFFDO_VERIFY_KEY* vk, const uint8_t* in,
                           size_t inLen, const char* tag, uint8_t* scratch,
                           size_t scratchSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
#ifndef NO_RSA
    int32_t alg = 0;
#endif

#ifdef NO_RSA
    (void)scratch;
    (void)scratchSz;
#endif
    if ((vk == NULL) || (in == NULL)) {
        return ret;
    }
    ret = (tag != NULL) ? wolfFDO_DomainAadEncode(tag, aad, sizeof(aad),
                                                  &aadLen) : WOLFFDO_SUCCESS;
    if (ret != WOLFFDO_SUCCESS) {
        /* nothing to do */
    }
    else if (vk->kind == 1) {
        ret = sign1_verify_ecc(vk, in, inLen, (aadLen > 0u) ? aad : NULL,
                               aadLen);
    }
#ifndef NO_RSA
    else if ((vk->kind == 2) && (scratch != NULL)) {
        ret = wolfFDO_Sign1VerifyRsa(&vk->u.rsa, in, inLen,
                                     (aadLen > 0u) ? aad : NULL, aadLen,
                                     scratch, scratchSz, &alg);
        if ((ret == WOLFFDO_SUCCESS) &&
            ((vk->pkType == WOLFFDO_PK_RSAPSS) !=
             ((alg == WOLFFDO_SG_PS256) || (alg == WOLFFDO_SG_PS384)))) {
            ret = WOLFFDO_E_PROTOCOL;
        }
    }
#endif
    else {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    return ret;
}
