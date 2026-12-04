/* mock_owner.c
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

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mock_owner.h"
#include <wolfssl/wolfcrypt/asn_public.h>
#include <wolfssl/wolfcrypt/hash.h>
#ifdef WOLFFDO_HAVE_MLDSA
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#endif

static const uint8_t mockCapFlags[1] = { 0x04 };

/* ----- CBOR building blocks ----- */

static int cbor_ok(int ret)
{
    return (ret == WOLFCOSE_SUCCESS) ? 0 : -1;
}

/* bstr .cbor uint */
static int wrap_uint(WOLFCOSE_CBOR_CTX* ctx, uint64_t v)
{
    size_t mark = 0u;
    int ret;

    ret = wolfFDO_CborWrapBegin(ctx, &mark);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(ctx, v));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    return ret;
}

/* bstr .cbor tstr */
static int wrap_tstr(WOLFCOSE_CBOR_CTX* ctx, const char* s)
{
    size_t mark = 0u;
    int ret;

    ret = wolfFDO_CborWrapBegin(ctx, &mark);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)s, strlen(s)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    return ret;
}

/* bstr .cbor bstr */
static int wrap_bstr(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* b, size_t len)
{
    size_t mark = 0u;
    int ret;

    ret = wolfFDO_CborWrapBegin(ctx, &mark);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, b, len));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    return ret;
}

/* RendezvousInfo = [[ [RVDns, "localhost"], [RVDevPort, 9998],
 * [RVProtocol, http], ?[RVIPAddress, 127.0.0.1], ?[RVDelaysec, n] ]] */
static int encode_rvinfo(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx)
{
    static const uint8_t loopback[4] = { 127, 0, 0, 1 };
    size_t n = 3u + (m->rvWithIp ? 1u : 0u) + ((m->rvDelay > 0u) ? 1u : 0u);
    int ret;

    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 1u));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, n));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(ctx, WOLFFDO_RV_DNS));
    }
    if (ret == 0) {
        ret = wrap_tstr(ctx, "localhost");
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(ctx, WOLFFDO_RV_DEVPORT));
    }
    if (ret == 0) {
        ret = wrap_uint(ctx, 9998u);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(ctx, WOLFFDO_RV_PROTOCOL));
    }
    if (ret == 0) {
        ret = wrap_uint(ctx, m->https ? WOLFFDO_RVPROT_HTTPS
                                      : WOLFFDO_RVPROT_HTTP);
    }
    if ((ret == 0) && m->rvWithIp) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(ctx, WOLFFDO_RV_IPADDRESS));
        }
        if (ret == 0) {
            ret = wrap_bstr(ctx, loopback, sizeof(loopback));
        }
    }
    if ((ret == 0) && (m->rvDelay > 0u)) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(ctx, WOLFFDO_RV_DELAYSEC));
        }
        if (ret == 0) {
            ret = wrap_uint(ctx, m->rvDelay);
        }
    }
    return ret;
}

static int encode_pubkey(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* spki,
                         size_t spkiLen, uint8_t pkType)
{
    WOLFFDO_PUBKEY pk;

    pk.pkType = pkType;
    pk.pkEnc = WOLFFDO_PKENC_X509;
    pk.body = spki;
    pk.bodyLen = spkiLen;
    return wolfFDO_PubKeyEncode(ctx, &pk);
}

/* OVHeader = [OVHProtVer, OVGuid, OVRVInfo, OVDeviceInfo, OVPubKey,
 * OVDevCertChainHash] */
static int build_ovheader(MOCK_OWNER* m)
{
    WOLFCOSE_CBOR_CTX ctx;
    int ret;

    ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->ovHeader, sizeof(m->ovHeader)));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 6u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, ((m->protVer != 0u)
                                                    ? m->protVer
                                                    : WOLFFDO_PROTVER) +
                                               (m->badProtVer ? 1u : 0u)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->guid, sizeof(m->guid)));
    }
    if (ret == 0) {
        ret = encode_rvinfo(m, &ctx);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)"mock-device",
                                         11u));
    }
    if (ret == 0) {
        ret = encode_pubkey(&ctx, m->mfgSpki, m->mfgSpkiLen, m->mfgPkType);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == 0) {
        m->ovHeaderLen = ctx.idx;
    }
    return ret;
}

/* ----- signing and encryption ----- */

#ifndef NO_RSA
/* 18([protected, {}, payload, signature]) with RS256 or PS256; wolfCOSE
 * signs ECC only, so the Sig_structure is built here */
static int rsa_sign1(MOCK_OWNER* m, const char* tag, const uint8_t* payload,
                     size_t payloadLen, uint8_t* out, size_t outSz,
                     size_t* outLen)
{
    /* {1: alg}, and the same with {2: [1]}, a crit the device cannot
     * honor: RS256 -257, PS256 -37, RS384 -258, PS384 -38 */
    static const uint8_t protRs[] = { 0xA1, 0x01, 0x39, 0x01, 0x00 };
    static const uint8_t protPs[] = { 0xA1, 0x01, 0x38, 0x24 };
    static const uint8_t protRs384[] = { 0xA1, 0x01, 0x39, 0x01, 0x01 };
    static const uint8_t protPs384[] = { 0xA1, 0x01, 0x38, 0x25 };
    static const uint8_t protRsCrit[] = { 0xA2, 0x01, 0x39, 0x01, 0x00,
                                          0x02, 0x81, 0x01 };
    static const uint8_t protPsCrit[] = { 0xA2, 0x01, 0x38, 0x24,
                                          0x02, 0x81, 0x01 };
    int pss = (m->ownerPkType == WOLFFDO_PK_RSAPSS);
    const uint8_t* prot = m->rsaCrit ? (pss ? protPsCrit : protRsCrit)
                        : m->rsaSha384 ? (pss ? protPs384 : protRs384)
                                       : (pss ? protPs : protRs);
    size_t protLen = m->rsaCrit ? (pss ? sizeof(protPsCrit)
                                       : sizeof(protRsCrit))
                   : m->rsaSha384 ? (pss ? sizeof(protPs384)
                                         : sizeof(protRs384))
                                  : (pss ? sizeof(protPs) : sizeof(protRs));
    int32_t hashType = m->rsaSha384 ? WOLFFDO_HASH_SHA384
                                    : WOLFFDO_HASH_SHA256;
    enum wc_HashType wcHash = m->rsaSha384 ? WC_HASH_TYPE_SHA384
                                           : WC_HASH_TYPE_SHA256;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH digest;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t encSig[80];
    uint8_t sig[512];
    size_t aadLen = 0u;
    int sigLen = 0;
    int ret;

    ret = (tag != NULL) ? wolfFDO_DomainAadEncode(tag, aad, sizeof(aad),
                                                  &aadLen) : 0;
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->scratch,
                                          sizeof(m->scratch)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)"Signature1",
                                         10u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, prot, protLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, aad, aadLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, payload, payloadLen));
    }
    if (ret == 0) {
        ret = wolfFDO_Hash(hashType, m->scratch, ctx.idx, &digest);
    }
    if ((ret == 0) && pss) {
        sigLen = wc_RsaPSS_Sign(digest.val, (word32)digest.len, sig,
                                sizeof(sig), wcHash,
                                m->rsaSha384 ? WC_MGF1SHA384 : WC_MGF1SHA256,
                                &m->ownerRsa, &m->rng);
    }
    else if (ret == 0) {
        word32 encLen = wc_EncodeSignature(encSig, digest.val,
                                           (word32)digest.len,
                                           wc_HashGetOID(wcHash));
        sigLen = (encLen > 0u) ? wc_RsaSSL_Sign(encSig, encLen, sig,
                                                sizeof(sig), &m->ownerRsa,
                                                &m->rng) : -1;
    }
    if ((ret == 0) && (sigLen != wc_RsaEncryptSize(&m->ownerRsa))) {
        ret = -1;
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, out, outSz));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTag(&ctx, 18u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, prot, protLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeMapStart(&ctx, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, payload, payloadLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, sig, (size_t)sigLen));
    }
    if (ret == 0) {
        *outLen = ctx.idx;
    }
    return ret;
}
#endif

static int sign1(MOCK_OWNER* m, ecc_key* key, const char* tag,
                 const uint8_t* payload, size_t payloadLen, uint8_t* out,
                 size_t outSz, size_t* outLen)
{
    WOLFCOSE_KEY ck;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
    int p384 = (wc_ecc_get_curve_id(key->idx) == ECC_SECP384R1);
    int ret;

#ifndef NO_RSA
    if ((key == &m->ownerKey) && m->ownerRsaInit) {
        return rsa_sign1(m, tag, payload, payloadLen, out, outSz, outLen);
    }
#endif
    ret = (tag != NULL) ? wolfFDO_DomainAadEncode(tag, aad, sizeof(aad),
                                                  &aadLen) : 0;
    if (ret == 0) {
        ret = cbor_ok(wc_CoseKey_Init(&ck));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CoseKey_SetEcc(&ck, p384 ? WOLFCOSE_CRV_P384
                                                  : WOLFCOSE_CRV_P256, key));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CoseSign1_Sign_ex(&ck, p384 ? WOLFFDO_SG_ES384
                                                     : WOLFFDO_SG_ES256,
                                           NULL, 0u,
                                           payload, payloadLen, NULL, 0u,
                                           (aadLen > 0u) ? aad : NULL,
                                           aadLen, m->scratch,
                                           sizeof(m->scratch), out, outSz,
                                           outLen, &m->rng, 0u));
        wc_CoseKey_Free(&ck);
    }
    return ret;
}

/* The device's EAT (TO1.ProveToRV, TO2.ProveDevice) against the public
 * key the test registered; 0 when none is registered. */
static int verify_device_eat(MOCK_OWNER* m, const uint8_t* tok, size_t len,
                             const char* tag)
{
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
    int ret;

    if (m->devPubLen == 0u) {
        return 0;
    }
    ret = (tag != NULL) ? wolfFDO_DomainAadEncode(tag, aad, sizeof(aad),
                                                  &aadLen) : 0;
    if ((ret == 0) && ((m->devSgType == WOLFFDO_SG_ES256) ||
                       (m->devSgType == WOLFFDO_SG_ES384))) {
        ecc_key ecc;
        WOLFCOSE_KEY ck;
        WOLFCOSE_HDR hdr;
        const uint8_t* vp = NULL;
        size_t vpLen = 0u;
        int es384 = (m->devSgType == WOLFFDO_SG_ES384);
        size_t half = es384 ? 48u : 32u;

        if (m->devPubLen != 2u * half) {
            return -1;
        }
        ret = wc_ecc_init(&ecc);
        if (ret == 0) {
            ret = wc_ecc_import_unsigned(&ecc, m->devPub, m->devPub + half,
                                         NULL, es384 ? ECC_SECP384R1
                                                     : ECC_SECP256R1);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CoseKey_Init(&ck));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CoseKey_SetEcc(&ck, es384 ? WOLFCOSE_CRV_P384
                                                       : WOLFCOSE_CRV_P256,
                                            &ecc));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CoseSign1_Verify(&ck, tok, len, NULL, 0u,
                                              (aadLen > 0u) ? aad : NULL,
                                              aadLen, m->scratch,
                                              sizeof(m->scratch), &hdr, &vp,
                                              &vpLen));
            wc_CoseKey_Free(&ck);
        }
        wc_ecc_free(&ecc);
    }
#ifdef WOLFFDO_HAVE_MLDSA
    else if ((ret == 0) && (m->devSgType == WOLFFDO_SG_HMLDSA65)) {
        WOLFCOSE_CBOR_CTX ctx;
        wc_MlDsaKey key;
        const uint8_t* prot = NULL;
        const uint8_t* payload = NULL;
        const uint8_t* sig = NULL;
        size_t protLen = 0u, payloadLen = 0u, sigLen = 0u, structLen = 0u;
        uint64_t tagv = 0u;
        uint8_t digest[32];
        int res = 0;

        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, tok, len));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_DecodeTag(&ctx, &tagv));
        }
        if ((ret == 0) && (tagv != 18u)) {
            ret = -1;
        }
        if (ret == 0) {
            ret = wolfFDO_CborExpectArray(&ctx, 4u);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_DecodeBstr(&ctx, &prot, &protLen));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_Skip(&ctx));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_DecodeBstr(&ctx, &payload, &payloadLen));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_DecodeBstr(&ctx, &sig, &sigLen));
        }
        if (ret == 0) {
            ret = wolfFDO_SigStructure(prot, protLen, aad, aadLen, payload,
                                       payloadLen, m->scratch,
                                       sizeof(m->scratch), &structLen);
        }
        if (ret == 0) {
            ret = wc_Sha256Hash(m->scratch, (word32)structLen, digest);
        }
        if (ret == 0) {
            ret = wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID);
            if (ret == 0) {
                ret = wc_MlDsaKey_SetParams(&key, WC_ML_DSA_65);
                if (ret == 0) {
                    ret = wc_MlDsaKey_ImportPubRaw(&key, m->devPub,
                                                   (word32)m->devPubLen);
                }
                if (ret == 0) {
                    ret = wc_MlDsaKey_VerifyCtxHash(&key, sig, (word32)sigLen,
                                                    NULL, 0, digest,
                                                    sizeof(digest),
                                                    WC_HASH_TYPE_SHA256,
                                                    &res);
                }
                wc_MlDsaKey_Free(&key);
            }
        }
        if ((ret == 0) && (res != 1)) {
            ret = -1;
        }
    }
#endif
    else if (ret == 0) {
        ret = -1;
    }
    if (ret == 0) {
        m->eatVerified++;
    }
    return (ret == 0) ? 0 : -1;
}

static int encrypt0(MOCK_OWNER* m, const uint8_t* plain, size_t plainLen,
                    uint8_t* out, size_t outSz, size_t* outLen)
{
    uint8_t iv[12];
    int ret;

    ret = wc_RNG_GenerateBlock(&m->rng, iv, (word32)sizeof(iv));
    if (ret == 0) {
        ret = cbor_ok(wc_CoseEncrypt0_Encrypt(&m->sekKey, m->cipher, iv,
                                              sizeof(iv), plain, plainLen,
                                              NULL, 0u, NULL, NULL, 0u,
                                              m->scratch, sizeof(m->scratch),
                                              out, outSz, outLen));
    }
    return ret;
}

static int decrypt0(MOCK_OWNER* m, const uint8_t* in, size_t inLen,
                    uint8_t* out, size_t outSz, size_t* outLen)
{
    WOLFCOSE_HDR hdr;

    return cbor_ok(wc_CoseEncrypt0_Decrypt(&m->sekKey, in, inLen, NULL, 0u,
                                           NULL, 0u, m->scratch,
                                           sizeof(m->scratch), &hdr, out,
                                           outSz, outLen));
}

/* ----- replies ----- */

static int reply_error(MOCK_OWNER* m, uint8_t prevMsg, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_ERRMSG em;
    int ret;

    memset(&em, 0, sizeof(em));
    em.code = WOLFFDO_EC_INVALID_MESSAGE_ERROR;
    em.prevMsg = prevMsg;
    em.str = "mock error";
    em.strLen = 10u;
    ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    if (ret == 0) {
        ret = wolfFDO_ErrMsgEncode(&ctx, &em);
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* DI.SetCredentials = [CapabilityFlags, VendorCapFlags, bstr .cbor OVHeader] */
static int reply_setcred(MOCK_OWNER* m, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    int v11 = (m->protVer == WOLFFDO_PROTVER_11);
    int ret;

    ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, v11 ? 1u : 3u));
    }
    if ((ret == 0) && !v11) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, mockCapFlags,
                                         sizeof(mockCapFlags)));
    }
    if ((ret == 0) && !v11) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->ovHeader, m->ovHeaderLen));
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* DI.SetHMAC = [Hmac]; DI.Done = [] */
static int reply_di_done(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                         size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* item = NULL;
    size_t itemLen = 0u;
    int ret;

    ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, req, reqLen));
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, 1u);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_SkipItem(&ctx, &item, &itemLen));
    }
    if ((ret == 0) && (itemLen <= sizeof(m->hmacRaw))) {
        WOLFCOSE_CBOR_CTX hc;
        WOLFFDO_HASH h;
        memcpy(m->hmacRaw, item, itemLen);
        m->hmacRawLen = itemLen;
        m->haveHmac = 1;
        if ((wc_CBOR_DecoderInit(&hc, item, itemLen) == WOLFCOSE_SUCCESS) &&
            (wolfFDO_HashDecode(&hc, &h) == WOLFFDO_SUCCESS) &&
            (h.type == WOLFFDO_HMAC_SHA384)) {
            m->hashType = WOLFFDO_HASH_SHA384;
        }
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 0u));
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* TO1.HelloRVAck = [CapabilityFlags, VendorCapFlags, NonceTO1Proof] */
static int reply_hello_rv_ack(MOCK_OWNER* m, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    int v11 = (m->protVer == WOLFFDO_PROTVER_11);
    int ret;

    ret = wc_RNG_GenerateBlock(&m->rng, nonce, (word32)sizeof(nonce));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, v11 ? 2u : 3u));
    }
    if ((ret == 0) && !v11) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, mockCapFlags,
                                         sizeof(mockCapFlags)));
    }
    if ((ret == 0) && !v11) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, nonce, sizeof(nonce)));
    }
    if ((ret == 0) && v11) {
        /* eBSigInfo */
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 2u));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeInt(&ctx, WOLFFDO_SG_ES256));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, NULL, 0u));
        }
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* to1d payload = [[RVTO2AddrEntry], to0dHash, bstr .cbor DelegateChain] with
 * one address, or to1dAddrs copies of it: dns localhost, port 9998, http */
static int build_to1d(MOCK_OWNER* m, uint8_t* out, size_t outSz,
                      size_t* outLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    static const uint8_t nul[1] = { 0xF6 };
    size_t i;
    size_t addrs = (m->to1dAddrs > 0u) ? m->to1dAddrs : 1u;
    int v11 = (m->protVer == WOLFFDO_PROTVER_11);
    int ret;

    memset(&h, 0, sizeof(h));
    h.type = WOLFFDO_HASH_SHA256;
    h.len = 32u;
    ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, v11 ? 2u : 3u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, addrs));
    }
    for (i = 0u; (ret == 0) && (i < addrs); i++) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeNull(&ctx));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeTstr(&ctx,
                                             (const uint8_t*)"localhost", 9u));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, 9998u));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(&ctx,
                                             m->https ? WOLFFDO_PROT_HTTPS
                                                      : WOLFFDO_PROT_HTTP));
        }
    }
    if (ret == 0) {
        ret = wolfFDO_HashEncode(&ctx, &h);
    }
    if ((ret == 0) && v11) {
        /* no delegate slot in 1.1 */
    }
    else if ((ret == 0) && (m->rvCount > 0u)) {
        size_t mark = 0u;
        ret = wolfFDO_CborWrapBegin(&ctx, &mark);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, m->rvCount));
        }
        for (i = 0u; (ret == 0) && (i < m->rvCount); i++) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->rvCert[i],
                                             m->rvCertLen[i]));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(&ctx, mark);
        }
    }
    else if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, nul, sizeof(nul)));
    }
    if (ret == 0) {
        ecc_key* signer = m->badTo1dKey ? &m->otherKey
                        : (m->rvCount > 0u) ? &m->rvLeafKey : &m->ownerKey;
        ret = sign1(m, signer, v11 ? NULL : WOLFFDO_AAD_OWNER_SIGN, m->plain,
                    ctx.idx, out, outSz, outLen);
    }
    return ret;
}

/* TO1.RVRedirect = [numTo1ds, idxTo1ds, [to1d]] */
static int reply_rv_redirect(MOCK_OWNER* m, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t to1dLen = 0u;
    int ret;

    if (m->protVer == WOLFFDO_PROTVER_11) {
        return build_to1d(m, m->body, sizeof(m->body), bodyLen);
    }
    ret = build_to1d(m, m->signedItem, sizeof(m->signedItem), &to1dLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 3u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, 1u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == 0) {
        ret = wolfFDO_CborEncodeRaw(&ctx, m->signedItem, to1dLen);
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* TO2.HelloDeviceAck20 = [CapabilityFlags, VendorCapFlags, Guid,
 * maxOwnerMessageSize, kex, ciphers, NonceTO2ProveDV_Prep, hashPrev] */
static int reply_hello_ack(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                           size_t* bodyLen)
{
    static const char* defaultOffer[2] = { "ECDH256", "ECDH384" };
    static const int bothCiphers[2] = { WOLFFDO_CIPHER_A128GCM,
                                        WOLFFDO_CIPHER_A256GCM };
    const char* const* offer = m->kexOffer;
    size_t offerCount = m->kexOfferCount;
    const int* ciphers = (m->cipherOfferCount > 0u) ? m->cipherOffer
                                                    : bothCiphers;
    size_t cipherCount = (m->cipherOfferCount > 0u) ? m->cipherOfferCount
                                                    : 2u;
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t guid[WOLFFDO_GUID_SZ];
    size_t i;
    int ret;

    if (offerCount == 0u) {
        offer = defaultOffer;
        offerCount = 2u;
    }
    memcpy(guid, m->guid, sizeof(guid));
    if (m->wrongGuid) {
        guid[0] ^= 0x01u;
    }
    ret = wolfFDO_Hash(WOLFFDO_HASH_SHA256, req, reqLen, &m->probeHash);
    if (m->badHashPrev) {
        m->probeHash.val[0] ^= 0x01u;
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&m->rng, m->nonceProveDv,
                                   (word32)sizeof(m->nonceProveDv));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 8u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, mockCapFlags,
                                         sizeof(mockCapFlags)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, guid, sizeof(guid)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, (m->ownerMsgMax > 0u)
                                                   ? m->ownerMsgMax : 4096u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, offerCount));
    }
    for (i = 0u; (ret == 0) && (i < offerCount); i++) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)offer[i],
                                         strlen(offer[i])));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, cipherCount));
    }
    for (i = 0u; (ret == 0) && (i < cipherCount); i++) {
        ret = cbor_ok(wc_CBOR_EncodeInt(&ctx, ciphers[i]));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->nonceProveDv,
                                         sizeof(m->nonceProveDv)));
    }
    if (ret == 0) {
        ret = wolfFDO_HashEncode(&ctx, &m->probeHash);
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* The device's EAT: claims {10: nonce, 256: ueid, -257: [suite, cipher,
 * xA, NonceTO2ProveOV, hashPrev2]}. */
static int parse_prove_device(MOCK_OWNER* m, const uint8_t* req,
                              size_t reqLen, const uint8_t** xA, size_t* xALen,
                              uint8_t* nonceOv)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    size_t count = 0u;
    size_t i;
    int64_t key = 0;
    int64_t c = 0;
    int ret;

    ret = wolfFDO_Sign1Payload(req, reqLen, &payload, &payloadLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeMapStart(&ctx, &count));
    }
    for (i = 0u; (ret == 0) && (i < count); i++) {
        ret = cbor_ok(wc_CBOR_DecodeInt(&ctx, &key));
        if ((ret == 0) && (key == WOLFFDO_EAT_FDO)) {
            ret = wolfFDO_CborExpectArray(&ctx, 5u);
            if (ret == 0) {
                ret = cbor_ok(wc_CBOR_DecodeTstr(&ctx, &s, &sLen));
            }
            if (ret == 0) {
                m->kexSuite = WOLFFDO_KEX_ECDH256;
                if ((sLen == 7u) && (memcmp(s, "ECDH384", 7u) == 0)) {
                    m->kexSuite = WOLFFDO_KEX_ECDH384;
                }
                else if ((sLen == 9u) && (memcmp(s, "DHKEXid14", 9u) == 0)) {
                    m->kexSuite = WOLFFDO_KEX_DHKEXID14;
                }
                else if ((sLen == 9u) && (memcmp(s, "DHKEXid15", 9u) == 0)) {
                    m->kexSuite = WOLFFDO_KEX_DHKEXID15;
                }
                else if ((sLen == 8u) && (memcmp(s, "MLKEM768", 8u) == 0)) {
                    m->kexSuite = WOLFFDO_KEX_MLKEM768;
                }
                else if ((sLen == 15u) &&
                         (memcmp(s, "ECDH256MLKEM768", 15u) == 0)) {
                    m->kexSuite = WOLFFDO_KEX_ECDH256_MLKEM768;
                }
                ret = cbor_ok(wc_CBOR_DecodeInt(&ctx, &c));
            }
            if (ret == 0) {
                m->cipher = (int)c;
                m->sekLen = (c == WOLFFDO_CIPHER_A256GCM) ? 32u : 16u;
                ret = cbor_ok(wc_CBOR_DecodeBstr(&ctx, xA, xALen));
            }
            if (ret == 0) {
                ret = wolfFDO_CborDecodeFixedBstr(&ctx, nonceOv,
                                                  WOLFFDO_NONCE_SZ);
            }
            if (ret == 0) {
                ret = cbor_ok(wc_CBOR_Skip(&ctx));
            }
        }
        else if (ret == 0) {
            ret = cbor_ok(wc_CBOR_Skip(&ctx));
        }
    }
    return ret;
}

static int sek_install(MOCK_OWNER* m)
{
    int ret;

    if (m->sekInit) {
        wc_CoseKey_Free(&m->sekKey);
    }
    ret = cbor_ok(wc_CoseKey_Init(&m->sekKey));
    if (ret == 0) {
        ret = cbor_ok(wc_CoseKey_SetSymmetric(&m->sekKey, m->sek, m->sekLen));
    }
    m->sekInit = (ret == 0);
    return ret;
}

#ifdef WOLFFDO_HAVE_MLKEM
/* the Owner side of ML-KEM-768: encapsulate against the device's key,
 * after the ECDH256 exchange in the hybrid suite */
static int kex_mlkem(MOCK_OWNER* m, const uint8_t* xA, size_t xALen,
                     uint8_t* xB, size_t xBSz, size_t* xBLen,
                     uint8_t* shSe, size_t shSeSz, size_t* shSeLen)
{
    MlKemKey key;
    size_t off = 0u;
    size_t ecdhLen = 0u;
    int ret = 0;

    if (m->kexSuite == WOLFFDO_KEX_ECDH256_MLKEM768) {
        ret = wolfFDO_KexEcdhInit(&m->kex, WOLFFDO_KEX_ECDH256, &m->rng);
        if (ret == 0) {
            ret = wolfFDO_KexEcdhGetParam(&m->kex, xB, xBSz, &off);
        }
        if ((ret == 0) && (xALen < WOLFFDO_ECDH256_PARAM_SZ)) {
            ret = -1;
        }
        if (ret == 0) {
            ret = wolfFDO_KexEcdhDerive(&m->kex, WOLFFDO_KEX_OWN_RAND_FIRST,
                                        xA, WOLFFDO_ECDH256_PARAM_SZ, shSe,
                                        shSeSz, &ecdhLen);
        }
        wolfFDO_KexEcdhFree(&m->kex);
        xA += WOLFFDO_ECDH256_PARAM_SZ;
        xALen -= WOLFFDO_ECDH256_PARAM_SZ;
    }
    if ((ret == 0) &&
        ((xALen != WOLFFDO_MLKEM768_EK_SZ) ||
         ((xBSz - off) < WOLFFDO_MLKEM768_CT_SZ) ||
         ((shSeSz - ecdhLen) < WOLFFDO_MLKEM_SS_SZ))) {
        ret = -1;
    }
    if (ret == 0) {
        ret = wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, INVALID_DEVID);
    }
    if (ret == 0) {
        ret = wc_MlKemKey_DecodePublicKey(&key, xA, (word32)xALen);
        if (ret == 0) {
            ret = wc_MlKemKey_Encapsulate(&key, xB + off, shSe + ecdhLen,
                                          &m->rng);
        }
        wc_MlKemKey_Free(&key);
    }
    if (ret == 0) {
        *xBLen = off + WOLFFDO_MLKEM768_CT_SZ;
        *shSeLen = ecdhLen + WOLFFDO_MLKEM_SS_SZ;
    }
    return ret;
}
#endif

static int session_keys(MOCK_OWNER* m, const uint8_t* xA, size_t xALen,
                        uint8_t* xB, size_t xBSz, size_t* xBLen)
{
    uint8_t shSe[WOLFFDO_KEX_MAX_SHSE_SZ];
    size_t shSeLen = 0u;
    int ret;

#ifdef WOLFFDO_HAVE_MLKEM
    if ((m->kexSuite == WOLFFDO_KEX_MLKEM768) ||
        (m->kexSuite == WOLFFDO_KEX_ECDH256_MLKEM768)) {
        ret = kex_mlkem(m, xA, xALen, xB, xBSz, xBLen, shSe, sizeof(shSe),
                        &shSeLen);
    }
    else
#endif
#ifndef NO_DH
    if ((m->kexSuite == WOLFFDO_KEX_DHKEXID14) ||
        (m->kexSuite == WOLFFDO_KEX_DHKEXID15)) {
        ret = wolfFDO_KexDhInit(&m->dh, m->kexSuite, &m->rng, xB, xBSz,
                                xBLen);
        if (ret == 0) {
            ret = wolfFDO_KexDhDerive(&m->dh, xA, xALen, shSe, sizeof(shSe),
                                      &shSeLen);
        }
        wolfFDO_KexDhFree(&m->dh);
    }
    else
#endif
    {
        ret = wolfFDO_KexEcdhInit(&m->kex, m->kexSuite, &m->rng);
        if (ret == 0) {
            ret = wolfFDO_KexEcdhGetParam(&m->kex, xB, xBSz, xBLen);
        }
        if (ret == 0) {
            ret = wolfFDO_KexEcdhDerive(&m->kex, WOLFFDO_KEX_OWN_RAND_FIRST, xA,
                                        xALen, shSe, sizeof(shSe), &shSeLen);
        }
        wolfFDO_KexEcdhFree(&m->kex);
    }
    if (ret == 0) {
        ret = wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, shSe, shSeLen, NULL, 0u, m->sek,
                          m->sekLen);
    }
    wolfFDO_Zero(shSe, sizeof(shSe));
    if (ret == 0) {
        ret = sek_install(m);
    }
    return ret;
}

/* TO2ProveOVHdrPayload20 = [bstr OVHeader, NumOVEntries, HMac,
 * NonceTO2ProveOV, xBKeyExchange, maxOwnerMessageSize, OwnerPubKey,
 * DelegateChain], signed by the Owner */
static int reply_prove_ovhdr(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                             size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* xA = NULL;
    size_t xALen = 0u;
    uint8_t xB[WOLFFDO_KEX_MAX_PARAM_SZ];
    size_t xBLen = 0u;
    uint8_t nonceOv[WOLFFDO_NONCE_SZ];
    uint8_t hmac[64];
    int ret;

    ret = m->haveHmac ? parse_prove_device(m, req, reqLen, &xA, &xALen,
                                           nonceOv) : -1;
    if (ret == 0) {
        ret = session_keys(m, xA, xALen, xB, sizeof(xB), &xBLen);
    }
    if (ret == 0) {
        memcpy(hmac, m->hmacRaw, m->hmacRawLen);
        if (m->badHmac) {
            hmac[m->hmacRawLen - 1u] ^= 0x01u;
        }
        if (m->badNonceOv) {
            nonceOv[0] ^= 0x01u;
        }
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 8u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->ovHeader, m->ovHeaderLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, (uint64_t)m->numEntries));
    }
    if (ret == 0) {
        ret = wolfFDO_CborEncodeRaw(&ctx, hmac, m->hmacRawLen);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, nonceOv, sizeof(nonceOv)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, xB, xBLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, (m->ownerMsgMax > 0u)
                                                   ? m->ownerMsgMax : 4096u));
    }
    if (ret == 0) {
        ret = encode_pubkey(&ctx, m->ownerSpki, m->ownerSpkiLen,
                            m->ownerPkType);
    }
    if ((ret == 0) && (m->onbCount > 0u)) {
        size_t i;
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, m->onbCount));
        for (i = 0u; (ret == 0) && (i < m->onbCount); i++) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->onbCert[i],
                                             m->onbCertLen[i]));
        }
    }
    else if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == 0) {
        ret = sign1(m, m->badOwnerSig ? &m->otherKey
                       : ((m->onbCount > 0u) ? &m->onbLeafKey : &m->ownerKey),
                    WOLFFDO_AAD_PROVE_OVHDR, m->plain, ctx.idx, m->body,
                    sizeof(m->body), bodyLen);
    }
    return ret;
}

/* OVEntryPayload = [OVEHashPrevEntry, OVEHashHdrInfo, OVEExtra, OVEPubKey];
 * entry 0 is signed by the manufacturer, the last entry names the Owner,
 * and a two-entry chain passes through midKey */
static int reply_entry(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                       size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX hdr;
    WOLFFDO_OVHEADER ovh;
    WOLFFDO_HASH prev;
    WOLFFDO_HASH info;
    size_t entryLen = 0u;
    uint64_t idx = 0u;
    int last;
    int ret;

    ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, req, reqLen));
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, 1u);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeUint(&ctx, &idx));
    }
    if ((ret == 0) && (idx >= (uint64_t)m->numEntries)) {
        ret = -1;
    }
    last = (ret == 0) && (idx == (uint64_t)(m->numEntries - 1));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&hdr, m->ovHeader, m->ovHeaderLen));
    }
    if (ret == 0) {
        ret = wolfFDO_OvHeaderDecode(&hdr, &ovh);
    }
    if ((ret == 0) && (idx == 0u)) {
        ret = wolfFDO_Hash2(m->hashType, m->ovHeader, m->ovHeaderLen,
                            m->hmacRaw, m->hmacRawLen, &prev);
    }
    else if (ret == 0) {
        ret = wolfFDO_Hash(m->hashType, m->entry0, m->entry0Len, &prev);
    }
    if (ret == 0) {
        ret = wolfFDO_Hash2(m->hashType, ovh.guid, WOLFFDO_GUID_SZ,
                            ovh.deviceInfo, ovh.deviceInfoLen, &info);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == 0) {
        ret = wolfFDO_HashEncode(&ctx, &prev);
    }
    if (ret == 0) {
        ret = wolfFDO_HashEncode(&ctx, &info);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == 0) {
        ret = last ? encode_pubkey(&ctx, m->ownerSpki, m->ownerSpkiLen,
                                   m->ownerPkType)
                   : encode_pubkey(&ctx, m->midSpki, m->midSpkiLen,
                                   WOLFFDO_PK_SECP256R1);
    }
    if (ret == 0) {
        ret = sign1(m, m->badEntrySig ? &m->otherKey
                                      : (idx == 0u) ? &m->mfgKey : &m->midKey,
                    (m->protVer == WOLFFDO_PROTVER_11) ? NULL
                                                       : WOLFFDO_AAD_OVENTRY,
                    m->plain, ctx.idx, m->signedItem, sizeof(m->signedItem),
                    &entryLen);
    }
    if ((ret == 0) && (idx == 0u)) {
        memcpy(m->entry0, m->signedItem, entryLen);
        m->entry0Len = entryLen;
    }
    /* TO2.OVNextEntry20 = [OVEntryNum, bstr OVEntry]; 1.1 carries the
     * entry inline */
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->body, sizeof(m->body)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 2u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, idx));
    }
    if (ret == 0) {
        ret = (m->protVer == WOLFFDO_PROTVER_11)
                  ? wolfFDO_CborEncodeRaw(&ctx, m->signedItem, entryLen)
                  : cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->signedItem, entryLen));
    }
    *bodyLen = ctx.idx;
    return ret;
}

/* TO2SetupDevicePayload = [DispositionCode, ReplacementCred / null,
 * maxDeviceServiceInfoSz]; ReplacementCred = [RendezvousInfo, Guid,
 * NonceTO2SetupDv, Owner2PubKey] */
static int reply_setup_device(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                              size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t guid2[WOLFFDO_GUID_SZ];
    size_t plainLen = 0u;
    size_t signedLen = 0u;
    uint64_t v = 0u;
    int ret;

    ret = decrypt0(m, req, reqLen, m->plain, sizeof(m->plain), &plainLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, m->plain, plainLen));
    }
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, 3u);
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeNull(&ctx);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeUint(&ctx, &v));
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, m->nonceSetupDv,
                                          sizeof(m->nonceSetupDv));
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&m->rng, guid2, (word32)sizeof(guid2));
        memcpy(m->guid2, guid2, sizeof(guid2));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 3u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, m->badDisposition ? 9u
                                                   : m->disable
                                                   ? WOLFFDO_DISP_DISABLE
                                                   : m->resale
                                                   ? WOLFFDO_DISP_RESALE
                                                   : WOLFFDO_DISP_CRED_REUSE));
    }
    if ((ret == 0) && m->resale) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
        if (ret == 0) {
            ret = encode_rvinfo(m, &ctx);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, guid2, sizeof(guid2)));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->nonceSetupDv,
                                             sizeof(m->nonceSetupDv)));
        }
        if (ret == 0) {
            ret = encode_pubkey(&ctx, m->ownerSpki, m->ownerSpkiLen,
                                m->ownerPkType);
        }
    }
    else if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, m->tinySvcInfo ? 4u
                                               : (m->svcInfoMax > 0u)
                                                     ? m->svcInfoMax : 1300u));
    }
    if (ret == 0) {
        ret = sign1(m, (!m->resale && (m->onbCount > 0u)) ? &m->onbLeafKey
                                                          : &m->ownerKey,
                    WOLFFDO_AAD_SETUP_DEVICE, m->plain, ctx.idx,
                    m->signedItem, sizeof(m->signedItem), &signedLen);
    }
    if (ret == 0) {
        ret = encrypt0(m, m->signedItem, signedLen, m->body,
                       sizeof(m->body), bodyLen);
    }
    return ret;
}

static int kv_begin(WOLFCOSE_CBOR_CTX* ctx, const char* key, size_t* mark)
{
    int ret;

    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 2u));
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)key, strlen(key)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapBegin(ctx, mark);
    }
    return ret;
}

/* the fdo.download messages for the configured file, in one ServiceInfo */
/* part 0: everything; 1: all but the data; 2: the data alone. With
 * splitDownload 2, part 1 also carries the first half of the data and
 * part 2 the rest. */
static int encode_download(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx, int part)
{
    WOLFFDO_HASH h;
    size_t mark = 0u;
    size_t items = m->noDownloadSha ? 4u : 5u;
    size_t off = 0u;
    size_t len = m->downloadLen;
    int ret;

    if (m->splitDownload == 2) {
        if (part == 1) {
            len /= 2u;
        }
        else if (part == 2) {
            off = len / 2u;
            len -= off;
        }
    }
    if ((part == 1) && (m->splitDownload != 2)) {
        items--;
    }
    else if (part == 2) {
        items = 1u;
    }
    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, items));
    if ((ret == 0) && (part == 2)) {
        ret = kv_begin(ctx, "fdo.download:data", &mark);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, m->download + off, len));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
        return ret;
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.download:active", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.download:name", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)"fw.bin", 6u));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.download:length", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(ctx, m->downloadLen));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if ((ret == 0) && !m->noDownloadSha) {
        ret = wolfFDO_Hash(WOLFFDO_HASH_SHA384, m->download, m->downloadLen,
                           &h);
        if (ret == 0) {
            ret = kv_begin(ctx, "fdo.download:sha-384", &mark);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, h.val, h.len));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
    }
    if ((ret == 0) && ((part != 1) || (m->splitDownload == 2))) {
        ret = kv_begin(ctx, "fdo.download:data", &mark);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, m->download + off, len));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
    }
    return ret;
}

/* fdo.command: active, command, args, may_fail, return_stdout,
 * return_stderr, execute in one ServiceInfo */
static int encode_command(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx)
{
    size_t mark = 0u;
    int ret;

    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 7u +
                                           (m->commandArgsSplit ? 1u : 0u) +
                                           (m->commandExecTwice ? 1u : 0u)));
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:active", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:command", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)m->command,
                                         strlen(m->command)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    /* args = bstr .cbor [tstr] inside the usual bstr .cbor value, whole
     * or as two pieces the device joins */
    if (ret == 0) {
        WOLFCOSE_CBOR_CTX a;
        uint8_t arr[80];
        size_t cut;
        size_t argc = (m->commandArgc > 0u) ? m->commandArgc : 1u;
        size_t i;
        ret = cbor_ok(wc_CBOR_EncoderInit(&a, arr, sizeof(arr)));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeArrayStart(&a, argc));
        }
        for (i = 0u; (ret == 0) && (i < argc); i++) {
            ret = cbor_ok(wc_CBOR_EncodeTstr(&a, (const uint8_t*)m->commandArg,
                                             strlen(m->commandArg)));
        }
        cut = m->commandArgsSplit ? (a.idx / 2u) : a.idx;
        if (ret == 0) {
            ret = kv_begin(ctx, "fdo.command:args", &mark);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, arr, cut));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
        if ((ret == 0) && m->commandArgsSplit) {
            ret = kv_begin(ctx, "fdo.command:args", &mark);
            if (ret == 0) {
                ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, arr + cut, a.idx - cut));
            }
            if (ret == 0) {
                ret = wolfFDO_CborWrapEnd(ctx, mark);
            }
        }
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:may_fail", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(m->commandMayFail ? wc_CBOR_EncodeTrue(ctx)
                                        : wc_CBOR_EncodeFalse(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:return_stdout", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:return_stderr", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(m->commandStderr ? wc_CBOR_EncodeTrue(ctx)
                                       : wc_CBOR_EncodeFalse(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.command:execute", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 0u));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if ((ret == 0) && m->commandExecTwice) {
        ret = kv_begin(ctx, "fdo.command:execute", &mark);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 0u));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
    }
    return ret;
}

/* every devmod key must come once, in the order of section 3.9.2 */
static void note_devmod(MOCK_OWNER* m, const uint8_t* key, size_t keyLen)
{
    static const char* const order[10] = { "active", "os", "arch", "version",
                                           "device", "sn", "sep", "bin",
                                           "nummodules", "modules" };
    const char* name = (const char*)key + 7;
    size_t nameLen = keyLen - 7u;
    unsigned i = m->devmodNext;

    /* sn is optional */
    if ((i == 5u) && ((nameLen != 2u) || (memcmp(name, "sn", 2u) != 0))) {
        i++;
    }
    if ((i < 10u) && (strlen(order[i]) == nameLen) &&
        (memcmp(name, order[i], nameLen) == 0)) {
        m->devmodNext = i + 1u;
        m->devmodDone = (m->devmodNext == 10u);
    }
    else {
        m->devmodOrderBad = 1;
    }
}

/* the device's fdo.command replies in a DeviceSvcInfo20 */
static int note_device_kvs(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx)
{
    WOLFCOSE_CBOR_CTX kv;
    const uint8_t* key = NULL;
    size_t keyLen = 0u;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    size_t count = 0u;
    size_t i;
    int64_t v = 0;
    int ret;

    ret = cbor_ok(wc_CBOR_DecodeArrayStart(ctx, &count));
    for (i = 0u; (ret == 0) && (i < count); i++) {
        ret = wolfFDO_CborExpectArray(ctx, 2u);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_DecodeTstr(ctx, &key, &keyLen));
        }
        if (ret == 0) {
            ret = wolfFDO_CborOpenBstr(ctx, &kv);
        }
        if (ret != 0) {
            break;
        }
        if ((keyLen > 7u) && (memcmp(key, "devmod:", 7u) == 0)) {
            note_devmod(m, key, keyLen);
        }
        else if ((keyLen == 18u) && (memcmp(key, "fdo.command:stdout", 18u) == 0)) {
            if ((wc_CBOR_DecodeBstr(&kv, &p, &pLen) == WOLFCOSE_SUCCESS) &&
                (pLen < sizeof(m->cmdStdout))) {
                memcpy(m->cmdStdout, p, pLen);
                m->cmdStdout[pLen] = '\0';
                m->cmdStdoutLen = pLen;
            }
        }
        else if ((keyLen == 18u) &&
                 (memcmp(key, "fdo.command:stderr", 18u) == 0)) {
            if ((wc_CBOR_DecodeBstr(&kv, &p, &pLen) == WOLFCOSE_SUCCESS) &&
                (pLen < sizeof(m->cmdStderr))) {
                memcpy(m->cmdStderr, p, pLen);
                m->cmdStderr[pLen] = '\0';
                m->cmdStderrLen = pLen;
            }
        }
        else if ((keyLen == 20u) &&
                 (memcmp(key, "fdo.command:exitcode", 20u) == 0)) {
            if (wc_CBOR_DecodeInt(&kv, &v) == WOLFCOSE_SUCCESS) {
                m->cmdExitCode = (int)v;
                m->gotExitCode = 1;
            }
        }
        else if ((keyLen == 17u) && (memcmp(key, "fdo.upload:active", 17u) == 0)) {
            (void)wolfFDO_CborDecodeBool(&kv, &m->uploadActive);
        }
        else if ((keyLen == 17u) && (memcmp(key, "fdo.upload:length", 17u) == 0)) {
            m->uploadHaveLen =
                (wc_CBOR_DecodeUint(&kv, &m->uploadLen) == WOLFCOSE_SUCCESS);
        }
        else if ((keyLen == 15u) && (memcmp(key, "fdo.upload:data", 15u) == 0)) {
            if ((wc_CBOR_DecodeBstr(&kv, &p, &pLen) == WOLFCOSE_SUCCESS) &&
                (pLen <= sizeof(m->upload) - m->uploadGot)) {
                memcpy(m->upload + m->uploadGot, p, pLen);
                m->uploadGot += pLen;
            }
        }
        else if ((keyLen == 15u) && (memcmp(key, "fdo.wget:active", 15u) == 0)) {
            (void)wolfFDO_CborDecodeBool(&kv, &m->wgetActive);
        }
        else if ((keyLen == 13u) && (memcmp(key, "fdo.wget:done", 13u) == 0)) {
            m->wgetDone = (wc_CBOR_DecodeInt(&kv, &m->wgetBytes) ==
                           WOLFCOSE_SUCCESS);
            m->wgetAnswers++;
        }
        else if ((keyLen == 14u) && (memcmp(key, "fdo.wget:error", 14u) == 0)) {
            if ((wc_CBOR_DecodeTstr(&kv, &p, &pLen) == WOLFCOSE_SUCCESS) &&
                (pLen < sizeof(m->wgetReason))) {
                memcpy(m->wgetReason, p, pLen);
                m->wgetReason[pLen] = '\0';
                m->wgetError = 1;
                m->wgetAnswers++;
            }
        }
        else if ((keyLen == 18u) &&
                 (memcmp(key, "fdo.upload:sha-384", 18u) == 0)) {
            m->uploadHaveSha = (wolfFDO_CborDecodeFixedBstr(&kv, m->uploadSha,
                                    sizeof(m->uploadSha)) == WOLFFDO_SUCCESS);
        }
    }
    return ret;
}

/* fdo.upload as go-fdo asks for it: active, need-sha, name */
static int encode_upload(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx)
{
    size_t mark = 0u;
    int ret;

    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, 3u));
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.upload:active", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.upload:need-sha", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(m->uploadNoSha ? wc_CBOR_EncodeFalse(ctx)
                                     : wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.upload:name", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)m->uploadName,
                                         strlen(m->uploadName)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    return ret;
}

/* fdo.wget as go-fdo asks for it: active, sha-384 when there is one, name,
 * url */
static int encode_wget(MOCK_OWNER* m, WOLFCOSE_CBOR_CTX* ctx)
{
    size_t mark = 0u;
    int ret;

    ret = cbor_ok(wc_CBOR_EncodeArrayStart(ctx, (m->wgetSha != NULL) ? 4u
                                                                     : 3u));
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.wget:active", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTrue(ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if ((ret == 0) && (m->wgetSha != NULL)) {
        ret = kv_begin(ctx, "fdo.wget:sha-384", &mark);
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(ctx, m->wgetSha, 48u));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(ctx, mark);
        }
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.wget:name", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)m->wgetName,
                                         strlen(m->wgetName)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == 0) {
        ret = kv_begin(ctx, "fdo.wget:url", &mark);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)m->wgetUrl,
                                         strlen(m->wgetUrl)));
    }
    if (ret == 0) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    return ret;
}

/* the whole file, and its SHA-384 when it was asked for */
static int upload_done(const MOCK_OWNER* m)
{
    return m->uploadHaveLen && (m->uploadGot >= m->uploadLen) &&
           (m->uploadNoSha || m->uploadHaveSha);
}

/* TO2.OwnerSvcInfo20 = [IsMoreServiceInfo, IsDone, ServiceInfo]: the
 * download once the device has nothing more to say, then the command, then
 * the upload, then done */
static int reply_owner_svcinfo(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                               size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t plainLen = 0u;
    int deviceMore = 0;
    int serve;
    int serveCmd;
    int waitCmd;
    int serveUl;
    int waitUl;
    int serveWg;
    int waitWg;
    int serveWg2;
    int waitWg2;
    int ret;

    m->devRounds++;
    ret = decrypt0(m, req, reqLen, m->plain, sizeof(m->plain), &plainLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, m->plain, plainLen));
    }
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, (m->protVer == WOLFFDO_PROTVER_11)
                                                ? 2u : 3u);
    }
    if ((ret == 0) && (m->protVer != WOLFFDO_PROTVER_11)) {
        ret = cbor_ok(wc_CBOR_Skip(&ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeBool(&ctx, &deviceMore);
    }
    if (ret == 0) {
        ret = note_device_kvs(m, &ctx);
    }
    serve = !deviceMore && (m->download != NULL) && !m->downloadSent;
    serveCmd = !deviceMore && !serve && (m->command != NULL) &&
               !m->commandSent;
    /* with a split download the first message carries IsMoreServiceInfo
     * and only the second one the data */
    if (serve && m->splitDownload && (m->downloadPart == 0)) {
        m->downloadPart = 1;
    }
    else if (serve && (m->downloadPart == 1)) {
        m->downloadPart = 2;
    }
    /* a command in flight keeps the exchange open until its exit code */
    waitCmd = m->commandSent && !m->gotExitCode;
    serveUl = !deviceMore && !serve && !serveCmd && !waitCmd &&
              (m->uploadName != NULL) && !m->uploadSent;
    waitUl = m->uploadSent && !upload_done(m);
    serveWg = !deviceMore && !serve && !serveCmd && !waitCmd && !serveUl &&
              !waitUl && (m->wgetUrl != NULL) && !m->wgetSent;
    waitWg = m->wgetSent && !m->wgetDone && !m->wgetError;
    serveWg2 = !deviceMore && !serve && !serveCmd && !waitCmd && !serveUl &&
               !waitUl && !serveWg && !waitWg && (m->wgetUrl2 != NULL) &&
               (m->wgetAnswers == 1u) && !m->wgetSent2;
    waitWg2 = m->wgetSent2 && (m->wgetAnswers < 2u);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 3u));
    }
    if (ret == 0) {
        ret = cbor_ok((m->downloadPart == 1) ? wc_CBOR_EncodeTrue(&ctx)
                                             : wc_CBOR_EncodeFalse(&ctx));
    }
    if (ret == 0) {
        ret = cbor_ok((deviceMore || serve || serveCmd || waitCmd || serveUl ||
                       waitUl || serveWg || waitWg || serveWg2 || waitWg2)
                          ? wc_CBOR_EncodeFalse(&ctx) : wc_CBOR_EncodeTrue(&ctx));
    }
    if ((ret == 0) && serve) {
        ret = encode_download(m, &ctx, m->downloadPart);
        m->downloadSent = (m->downloadPart != 1);
    }
    else if ((ret == 0) && serveCmd) {
        ret = encode_command(m, &ctx);
        m->commandSent = 1;
    }
    else if ((ret == 0) && serveUl) {
        ret = encode_upload(m, &ctx);
        m->uploadSent = 1;
    }
    else if ((ret == 0) && serveWg) {
        ret = encode_wget(m, &ctx);
        m->wgetSent = 1;
    }
    else if ((ret == 0) && serveWg2) {
        size_t mark = 0u;

        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 1u));
        if (ret == 0) {
            ret = kv_begin(&ctx, "fdo.wget:url", &mark);
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeTstr(&ctx,
                                             (const uint8_t*)m->wgetUrl2,
                                             strlen(m->wgetUrl2)));
        }
        if (ret == 0) {
            ret = wolfFDO_CborWrapEnd(&ctx, mark);
        }
        m->wgetSent2 = 1;
    }
    else if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 0u));
    }
    if (ret == 0) {
        ret = encrypt0(m, m->plain, ctx.idx, m->body, sizeof(m->body),
                       bodyLen);
    }
    return ret;
}

/* TO2.DoneAck20 = [NonceTO2SetupDv] */
static int reply_done_ack(MOCK_OWNER* m, const uint8_t* req, size_t reqLen,
                          size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    const uint8_t* item = NULL;
    size_t itemLen = 0u;
    size_t count = 0u;
    size_t plainLen = 0u;
    int ret;

    ret = decrypt0(m, req, reqLen, m->plain, sizeof(m->plain), &plainLen);
    /* [NonceTO2ProveDv, ReplacementHMac / null] (2.0), [NonceTO2ProveDv]
     * (1.1) */
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, m->plain, plainLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeArrayStart(&ctx, &count));
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce));
    }
    if ((ret == 0) && (memcmp(nonce, m->nonceProveDv, sizeof(nonce)) != 0)) {
        ret = -1;
    }
    m->hmacNewLen = 0u;
    if ((ret == 0) && (count >= 2u)) {
        ret = cbor_ok(wc_CBOR_SkipItem(&ctx, &item, &itemLen));
        if ((ret == 0) && (item[0] != 0xF6u) &&
            (itemLen <= sizeof(m->hmacNew))) {
            memcpy(m->hmacNew, item, itemLen);
            m->hmacNewLen = itemLen;
        }
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->nonceSetupDv,
                                         sizeof(m->nonceSetupDv)));
    }
    if (ret == 0) {
        ret = encrypt0(m, m->plain, ctx.idx, m->body, sizeof(m->body),
                       bodyLen);
    }
    return ret;
}

static void note_error(MOCK_OWNER* m, const uint8_t* req, size_t reqLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_ERRMSG em;

    m->gotError = 1;
    if ((wc_CBOR_DecoderInit(&ctx, req, reqLen) == WOLFCOSE_SUCCESS) &&
        (wolfFDO_ErrMsgDecode(&ctx, &em) == WOLFFDO_SUCCESS)) {
        m->errorCode = (uint16_t)em.code;
        m->errorPrevMsg = em.prevMsg;
    }
}

/* ----- FDO 1.1 ----- */

/* The Owner side of the ECDH exchange when the Owner goes first: xA now,
 * the keys once the device's xB arrives. */
static int kex_start11(MOCK_OWNER* m, uint8_t* xA, size_t xASz, size_t* xALen)
{
    int ret;

    ret = wolfFDO_KexEcdhInit(&m->kex, WOLFFDO_KEX_ECDH256, &m->rng);
    if (ret == 0) {
        ret = wolfFDO_KexEcdhGetParam(&m->kex, xA, xASz, xALen);
    }
    return ret;
}

static int kex_finish11(MOCK_OWNER* m, const uint8_t* xB, size_t xBLen)
{
    uint8_t shSe[WOLFFDO_KEX_ECDH_SHSE_SZ];
    size_t shSeLen = 0u;
    int ret;

    ret = wolfFDO_KexEcdhDerive(&m->kex, WOLFFDO_KEX_PEER_RAND_FIRST, xB, xBLen,
                                shSe, sizeof(shSe), &shSeLen);
    if (ret == 0) {
        ret = wolfFDO_Kdf(WOLFFDO_HMAC_SHA256, shSe, shSeLen, NULL, 0u, m->sek,
                          m->sekLen);
    }
    wolfFDO_Zero(shSe, sizeof(shSe));
    wolfFDO_KexEcdhFree(&m->kex);
    if (ret == 0) {
        ret = sek_install(m);
    }
    return ret;
}

/* TO2.HelloDevice = [maxDeviceMessageSize, Guid, NonceTO2ProveOV,
 * kexSuiteName, cipherSuite, eASigInfo] -> TO2.ProveOVHdr: payload
 * [bstr OVHeader, NumOVEntries, HMac, NonceTO2ProveOV, eBSigInfo, xA,
 * HelloDeviceHash, maxOwnerMessageSize] with CUPHNonce and CUPHOwnerPubKey
 * in the unprotected header */
static int reply_prove_ovhdr11(MOCK_OWNER* m, const uint8_t* req,
                               size_t reqLen, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    uint8_t nonceOv[WOLFFDO_NONCE_SZ];
    uint8_t xA[WOLFFDO_KEX_ECDH_PARAM_SZ];
    uint8_t unprot[8 + WOLFFDO_NONCE_SZ + MOCK_SPKI_SZ + 16];
    size_t xALen = 0u;
    size_t unprotLen = 0u;
    uint64_t v = 0u;
    int64_t c = 0;
    const uint8_t* s = NULL;
    size_t sLen = 0u;
    int ret;

    ret = m->haveHmac ? cbor_ok(wc_CBOR_DecoderInit(&ctx, req, reqLen)) : -1;
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, 6u);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeUint(&ctx, &v));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_Skip(&ctx));
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, nonceOv, sizeof(nonceOv));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeTstr(&ctx, &s, &sLen));
    }
    if ((ret == 0) && ((sLen != 7u) || (memcmp(s, "ECDH256", 7u) != 0))) {
        ret = -1;
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeInt(&ctx, &c));
        m->cipher = (int)c;
        m->sekLen = (c == WOLFFDO_CIPHER_A256GCM) ? 32u : 16u;
    }
    if (ret == 0) {
        ret = wolfFDO_Hash(WOLFFDO_HASH_SHA256, req, reqLen, &h);
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&m->rng, m->nonceProveDv,
                                   (word32)sizeof(m->nonceProveDv));
    }
    if (ret == 0) {
        ret = kex_start11(m, xA, sizeof(xA), &xALen);
    }
    if (m->badNonceOv) {
        nonceOv[0] ^= 0x01u;
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 8u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->ovHeader, m->ovHeaderLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, (uint64_t)m->numEntries));
    }
    if (ret == 0) {
        ret = wolfFDO_CborEncodeRaw(&ctx, m->hmacRaw, m->hmacRawLen);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, nonceOv, sizeof(nonceOv)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 2u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeInt(&ctx, WOLFFDO_SG_ES256));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, NULL, 0u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, xA, xALen));
    }
    if (ret == 0) {
        ret = wolfFDO_HashEncode(&ctx, &h);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, 4096u));
    }
    /* unprotected = {256: NonceTO2ProveDv, 257: OwnerPubKey} */
    if (ret == 0) {
        WOLFCOSE_CBOR_CTX u;
        ret = cbor_ok(wc_CBOR_EncoderInit(&u, unprot, sizeof(unprot)));
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeMapStart(&u, 2u));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(&u, WOLFFDO_HDR11_CUPH_NONCE));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeBstr(&u, m->nonceProveDv,
                                             sizeof(m->nonceProveDv)));
        }
        if (ret == 0) {
            ret = cbor_ok(wc_CBOR_EncodeUint(&u, WOLFFDO_HDR11_CUPH_OWNER_KEY));
        }
        if (ret == 0) {
            ret = encode_pubkey(&u, m->ownerSpki, m->ownerSpkiLen,
                                m->ownerPkType);
        }
        unprotLen = u.idx;
    }
    if (ret == 0) {
        ret = wolfFDO_Sign1Build(&wolfFDO_KeySw,
                                 m->badOwnerSig ? &m->otherSw : &m->ownerSw,
                                 (m->ownerPkType == WOLFFDO_PK_SECP384R1)
                                     ? WOLFFDO_SG_ES384 : WOLFFDO_SG_ES256,
                                 m->plain, ctx.idx, NULL, 0u, unprot,
                                 unprotLen,
                                 m->scratch, sizeof(m->scratch), m->body,
                                 sizeof(m->body), bodyLen);
    }
    return ret;
}

/* TO2.ProveDevice: EAT with EAT-FDO = [xB] and EUPHNonce = NonceTO2SetupDv
 * -> TO2.SetupDevice: [RendezvousInfo, Guid, NonceTO2SetupDv, Owner2Key]
 * signed by Owner2 and encrypted. The same values mean reuse. */
static int reply_setup_device11(MOCK_OWNER* m, const uint8_t* req,
                                size_t reqLen, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* item = NULL;
    size_t itemLen = 0u;
    const uint8_t* xB = NULL;
    size_t xBLen = 0u;
    size_t count = 0u;
    size_t i;
    int64_t key = 0;
    uint8_t guid2[WOLFFDO_GUID_SZ];
    size_t signedLen = 0u;
    int ret;

    ret = wolfFDO_Sign1Unprotected(req, reqLen, WOLFFDO_HDR11_EUPH_NONCE, &item,
                                   &itemLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, item, itemLen));
    }
    if (ret == 0) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, m->nonceSetupDv,
                                          sizeof(m->nonceSetupDv));
    }
    if (ret == 0) {
        ret = wolfFDO_Sign1Payload(req, reqLen, &payload, &payloadLen);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecodeMapStart(&ctx, &count));
    }
    for (i = 0u; (ret == 0) && (i < count); i++) {
        ret = cbor_ok(wc_CBOR_DecodeInt(&ctx, &key));
        if ((ret == 0) && (key == WOLFFDO_EAT_FDO)) {
            ret = wolfFDO_CborExpectArray(&ctx, 1u);
            if (ret == 0) {
                ret = cbor_ok(wc_CBOR_DecodeBstr(&ctx, &xB, &xBLen));
            }
        }
        else if (ret == 0) {
            ret = cbor_ok(wc_CBOR_Skip(&ctx));
        }
    }
    if ((ret == 0) && (xB == NULL)) {
        ret = -1;
    }
    if (ret == 0) {
        ret = kex_finish11(m, xB, xBLen);
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&m->rng, guid2, (word32)sizeof(guid2));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 4u));
    }
    if (ret == 0) {
        ret = encode_rvinfo(m, &ctx);
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->resale ? guid2 : m->guid,
                                         WOLFFDO_GUID_SZ));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeBstr(&ctx, m->nonceSetupDv,
                                         sizeof(m->nonceSetupDv)));
    }
    if (ret == 0) {
        ret = encode_pubkey(&ctx, m->ownerSpki, m->ownerSpkiLen,
                            m->ownerPkType);
    }
    if (ret == 0) {
        ret = sign1(m, &m->ownerKey, NULL, m->plain, ctx.idx, m->signedItem,
                    sizeof(m->signedItem), &signedLen);
    }
    if (ret == 0) {
        ret = encrypt0(m, m->signedItem, signedLen, m->body, sizeof(m->body),
                       bodyLen);
    }
    return ret;
}

/* TO2.DeviceServiceInfoReady = [ReplacementHMac / null,
 * maxOwnerServiceInfoSz] -> TO2.OwnerServiceInfoReady =
 * [maxDeviceServiceInfoSz] */
static int reply_svcinfo_ready11(MOCK_OWNER* m, const uint8_t* req,
                                 size_t reqLen, size_t* bodyLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t plainLen = 0u;
    int ret;

    ret = decrypt0(m, req, reqLen, m->plain, sizeof(m->plain), &plainLen);
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_DecoderInit(&ctx, m->plain, plainLen));
    }
    if (ret == 0) {
        ret = wolfFDO_CborExpectArray(&ctx, 2u);
    }
    if (ret == 0) {
        /* a replacement HMAC is expected exactly when a new credential
         * was issued */
        if (m->resale != !wolfFDO_CborIsNull(&ctx)) {
            ret = -1;
        }
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncoderInit(&ctx, m->plain, sizeof(m->plain)));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == 0) {
        ret = cbor_ok(wc_CBOR_EncodeUint(&ctx, m->tinySvcInfo ? 4u
                                               : (m->svcInfoMax > 0u)
                                                     ? m->svcInfoMax : 1300u));
    }
    if (ret == 0) {
        ret = encrypt0(m, m->plain, ctx.idx, m->body, sizeof(m->body),
                       bodyLen);
    }
    return ret;
}

/* ----- HTTP ----- */

static int handle(MOCK_OWNER* m, unsigned type, const uint8_t* req,
                  size_t reqLen)
{
    size_t bodyLen = 0u;
    unsigned replyType = type + 1u;
    int status = (m->httpStatus != 0) ? m->httpStatus : 200;
    int ret;

    m->requests++;
    if (type == WOLFFDO_MSG_ERROR) {
        note_error(m, req, reqLen);
        replyType = WOLFFDO_MSG_ERROR;
        ret = 0;
    }
    else if (((int)type == m->errorAt) ||
             (m->commandAbandon && m->commandSent && !m->gotExitCode &&
              (type == WOLFFDO_MSG_TO2_DEV_SVCINFO))) {
        ret = reply_error(m, (uint8_t)type, &bodyLen);
        replyType = WOLFFDO_MSG_ERROR;
        status = 500;
    }
    else {
        switch (type) {
            case WOLFFDO_MSG_DI_APPSTART:
                ret = reply_setcred(m, &bodyLen);
                break;
            case WOLFFDO_MSG_DI_SETHMAC:
                ret = reply_di_done(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG_TO1_HELLO_RV:
                ret = reply_hello_rv_ack(m, &bodyLen);
                break;
            case WOLFFDO_MSG_TO1_PROVE_TO_RV:
                ret = verify_device_eat(m, req, reqLen,
                                        (m->protVer == WOLFFDO_PROTVER_11)
                                            ? NULL : WOLFFDO_AAD_PROVE_TO_RV);
                if (ret == 0) {
                    ret = reply_rv_redirect(m, &bodyLen);
                }
                break;
            case WOLFFDO_MSG_TO2_HELLO_PROBE:
                ret = reply_hello_ack(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG_TO2_PROVE_DEVICE:
                ret = verify_device_eat(m, req, reqLen,
                                        WOLFFDO_AAD_PROVE_DEVICE);
                if (ret == 0) {
                    ret = reply_prove_ovhdr(m, req, reqLen, &bodyLen);
                }
                break;
            case WOLFFDO_MSG_TO2_GET_OVENTRY:
                ret = reply_entry(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG_TO2_DEV_SVCINFO_RDY:
                /* a retried TO2 is served the file again */
                m->svcInfoStarts++;
                m->downloadPart = 0;
                m->downloadSent = 0;
                m->uploadSent = 0;
                m->uploadGot = 0u;
                m->uploadHaveLen = 0;
                m->uploadHaveSha = 0;
                m->wgetSent = 0;
                m->wgetDone = 0;
                m->wgetError = 0;
                m->wgetSent2 = 0;
                m->wgetAnswers = 0u;
                ret = reply_setup_device(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG_TO2_DEV_SVCINFO:
                ret = reply_owner_svcinfo(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG_TO2_DONE:
                ret = reply_done_ack(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG11_TO2_HELLO_DEVICE:
                ret = reply_prove_ovhdr11(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG11_TO2_GET_OVENTRY:
                ret = reply_entry(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG11_TO2_PROVE_DEVICE:
                ret = verify_device_eat(m, req, reqLen, NULL);
                if (ret == 0) {
                    ret = reply_setup_device11(m, req, reqLen, &bodyLen);
                }
                break;
            case WOLFFDO_MSG11_TO2_DEV_SVCINFO_RDY:
                m->downloadPart = 0;
                m->downloadSent = 0;
                m->uploadSent = 0;
                m->uploadGot = 0u;
                m->uploadHaveLen = 0;
                m->uploadHaveSha = 0;
                m->wgetSent = 0;
                m->wgetDone = 0;
                m->wgetError = 0;
                m->wgetSent2 = 0;
                m->wgetAnswers = 0u;
                ret = reply_svcinfo_ready11(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG11_TO2_DEV_SVCINFO:
                ret = reply_owner_svcinfo(m, req, reqLen, &bodyLen);
                break;
            case WOLFFDO_MSG11_TO2_DONE:
                ret = reply_done_ack(m, req, reqLen, &bodyLen);
                break;
            default:
                ret = -1;
                break;
        }
    }
    if (ret != 0) {
        printf("  mock: no reply for message %u (%d)\n", type, ret);
        ret = reply_error(m, (uint8_t)type, &bodyLen);
        replyType = WOLFFDO_MSG_ERROR;
        status = 500;
    }
    if (ret == 0) {
        size_t declared;
        int n;
        if ((int)type == m->garbageAt) {
            memset(m->body, 0xFF, 8u);
            bodyLen = 8u;
        }
        if ((int)type == m->wrongTypeAt) {
            replyType += 7u;
        }
        declared = bodyLen;
        if ((int)type == m->shortLenAt) {
            declared = bodyLen / 2u;
        }
        if ((int)type == m->longLenAt) {
            declared = bodyLen + 64u;
        }
        if ((int)type == m->noBodyAt) {
            n = snprintf((char*)m->resp, sizeof(m->resp),
                         "HTTP/1.1 400 Bad Request\r\n"
                         "Content-Length: 0\r\n\r\n");
            bodyLen = 0u;
        }
        else {
            n = snprintf((char*)m->resp, sizeof(m->resp),
                         "HTTP/1.1 %d %s\r\nContent-Type: application/cbor\r\n"
                         "Content-Length: %u\r\nMessage-Type: %u\r\n"
                         "Authorization: Bearer mock\r\n\r\n", status,
                         (status == 200) ? "OK" : "Error", (unsigned)declared,
                         replyType);
        }
        memcpy(m->resp + n, m->body, bodyLen);
        if (((int)type == m->cutAt) ||
            (m->cutDownload && (m->downloadPart == 2) && m->downloadSent) ||
            ((m->cutUploadAt > 0u) && (m->uploadGot >= m->cutUploadAt)) ||
            ((m->cutRound > 0u) && (m->devRounds == m->cutRound))) {
            bodyLen /= 2u;
            m->cutDownload = 0;
            m->cutUploadAt = 0u;
            m->cutRound = 0u;
        }
        m->respLen = (size_t)n + bodyLen;
        m->respPos = 0u;
    }
    return ret;
}

static int mk_connect(void* ctx, const char* host, uint16_t port, int tls,
                      const WOLFFDO_HASH* svCertHash)
{
    MOCK_OWNER* m = (MOCK_OWNER*)ctx;

    (void)port; (void)svCertHash;
    if (m->failConnects > 0) {
        m->failConnects--;
        return -1;
    }
    if ((m->failHost != NULL) && (m->failHostTimes > 0) &&
        (strcmp(host, m->failHost) == 0)) {
        m->failHostTimes--;
        m->hostFails++;
        return -1;
    }
    m->reqLen = 0u;
    m->respLen = 0u;
    m->respPos = 0u;
    m->closed = 0;
    m->connects++;
    return tls ? -1 : 0;
}

/* the client sends the header and the body in separate calls; act once the
 * whole request is in */
static int mk_send(void* ctx, const uint8_t* buf, size_t sz)
{
    MOCK_OWNER* m = (MOCK_OWNER*)ctx;
    const char* hdrEnd;
    const char* cl;
    unsigned type = 0u;
    unsigned contentLen = 0u;
    size_t hdrLen;

    /* sent into a connection the server closed: the bytes go nowhere */
    if (m->closed) {
        return 0;
    }
    if ((m->reqLen + sz) > sizeof(m->req)) {
        return -1;
    }
    memcpy(m->req + m->reqLen, buf, sz);
    m->reqLen += sz;
    m->req[m->reqLen] = '\0';
    hdrEnd = strstr((const char*)m->req, "\r\n\r\n");
    if (hdrEnd == NULL) {
        return 0;
    }
    hdrLen = (size_t)(hdrEnd + 4 - (const char*)m->req);
    cl = strstr((const char*)m->req, "Content-Length: ");
    if ((cl != NULL) && (cl < hdrEnd)) {
        contentLen = (unsigned)strtoul(cl + 16, NULL, 10);
    }
    if (m->reqLen < (hdrLen + contentLen)) {
        return 0;
    }
    if (sscanf((const char*)m->req, "POST /fdo/%u/msg/%u ", &m->pathVer,
               &type) != 2) {
        return -1;
    }
    if (m->pathVer != ((m->protVer != 0u) ? m->protVer : WOLFFDO_PROTVER)) {
        return -1;
    }
    (void)handle(m, type, m->req + hdrLen, contentLen);
    m->reqLen = 0u;
    return 0;
}

static int mk_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                   uint32_t timeoutMs)
{
    MOCK_OWNER* m = (MOCK_OWNER*)ctx;
    size_t left = m->respLen - m->respPos;

    (void)timeoutMs;
    if (m->closed) {
        *got = 0u;
        return 0;
    }
    if (left > sz) {
        left = sz;
    }
    if (m->recvOneByte && (left > 1u)) {
        left = 1u;
    }
    memcpy(buf, m->resp + m->respPos, left);
    m->respPos += left;
    *got = left;
    if (m->closeAfterReply && (m->respLen > 0u) && (m->respPos == m->respLen)) {
        m->closed = 1;
    }
    return 0;
}

static int mk_close(void* ctx)
{
    (void)ctx;
    return 0;
}

const WOLFFDO_NET_CB mockNet = { mk_connect, mk_send, mk_recv, mk_close };

static int make_key(MOCK_OWNER* m, ecc_key* key, uint8_t* spki, size_t* spkiLen)
{
    int ret;

    ret = wc_ecc_init(key);
    if (ret == 0) {
        ret = wc_ecc_make_key_ex(&m->rng, 32, key, ECC_SECP256R1);
    }
    if (ret == 0) {
        ret = wc_EccPublicKeyToDer(key, spki, MOCK_SPKI_SZ, 1);
        if (ret > 0) {
            *spkiLen = (size_t)ret;
            ret = 0;
        }
    }
    return ret;
}

int mock_owner_init(MOCK_OWNER* m)
{
    int ret;

    memset(m, 0, sizeof(*m));
    m->ownerPkType = WOLFFDO_PK_SECP256R1;
    m->mfgPkType = WOLFFDO_PK_SECP256R1;
    m->hashType = WOLFFDO_HASH_SHA256;
    ret = wc_InitRng(&m->rng);
    if (ret == 0) {
        ret = make_key(m, &m->mfgKey, m->mfgSpki, &m->mfgSpkiLen);
    }
    if (ret == 0) {
        ret = make_key(m, &m->ownerKey, m->ownerSpki, &m->ownerSpkiLen);
    }
    if (ret == 0) {
        ret = make_key(m, &m->otherKey, m->otherSpki, &m->otherSpkiLen);
    }
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&m->otherSw, &m->rng, &m->otherKey);
    }
    if (ret == 0) {
        ret = wc_ecc_init(&m->midKey);
    }
    if (ret == 0) {
        ret = wc_RNG_GenerateBlock(&m->rng, m->guid, (word32)sizeof(m->guid));
    }
    if (ret == 0) {
        /* with no entries the manufacturer must be the Owner */
        memcpy(m->mfgSpki, m->ownerSpki, m->ownerSpkiLen);
        m->mfgSpkiLen = m->ownerSpkiLen;
        wc_ecc_free(&m->mfgKey);
        ret = wc_ecc_init(&m->mfgKey);
    }
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&m->ownerSw, &m->rng, &m->ownerKey);
    }
    if (ret == 0) {
        ret = build_ovheader(m);
    }
    return ret;
}

/* A one-entry voucher: a separate manufacturer key opens the chain. */
int mock_owner_chain(MOCK_OWNER* m)
{
    int ret;

    wc_ecc_free(&m->mfgKey);
    ret = make_key(m, &m->mfgKey, m->mfgSpki, &m->mfgSpkiLen);
    if (ret == 0) {
        m->numEntries = 1;
        ret = build_ovheader(m);
    }
    return ret;
}

int mock_owner_chain2(MOCK_OWNER* m)
{
    int ret;

    ret = mock_owner_chain(m);
    if (ret == 0) {
        ret = make_key(m, &m->midKey, m->midSpki, &m->midSpkiLen);
    }
    if (ret == 0) {
        m->numEntries = 2;
    }
    return ret;
}

int mock_owner_set_rsa(MOCK_OWNER* m, int pss)
{
    return mock_owner_set_rsa_ex(m, pss, 2048, 0);
}

int mock_owner_set_rsa_ex(MOCK_OWNER* m, int pss, int bits, int sha384)
{
#ifndef NO_RSA
    int ret;

    m->rsaSha384 = sha384;
    ret = wc_InitRsaKey(&m->ownerRsa, NULL);
    if (ret == 0) {
        m->ownerRsaInit = 1;
        ret = wc_RsaSetRNG(&m->ownerRsa, &m->rng);
    }
    if (ret == 0) {
        ret = wc_MakeRsaKey(&m->ownerRsa, bits, 65537, &m->rng);
    }
    if (ret == 0) {
        ret = wc_RsaKeyToPublicDer(&m->ownerRsa, m->ownerSpki, MOCK_SPKI_SZ);
        if (ret > 0) {
            m->ownerSpkiLen = (size_t)ret;
            ret = 0;
        }
    }
    if (ret == 0) {
        m->ownerPkType = pss ? WOLFFDO_PK_RSAPSS : WOLFFDO_PK_RSAPKCS;
        if (m->numEntries == 0) {
            memcpy(m->mfgSpki, m->ownerSpki, m->ownerSpkiLen);
            m->mfgSpkiLen = m->ownerSpkiLen;
            m->mfgPkType = m->ownerPkType;
        }
        ret = build_ovheader(m);
    }
    return ret;
#else
    (void)m; (void)pss; (void)bits; (void)sha384;
    return -1;
#endif
}

int mock_owner_set_p384(MOCK_OWNER* m)
{
    int ret;

    wc_ecc_free(&m->ownerKey);
    ret = wc_ecc_init(&m->ownerKey);
    if (ret == 0) {
        ret = wc_ecc_make_key_ex(&m->rng, 48, &m->ownerKey, ECC_SECP384R1);
    }
    if (ret == 0) {
        ret = wc_EccPublicKeyToDer(&m->ownerKey, m->ownerSpki, MOCK_SPKI_SZ, 1);
        if (ret > 0) {
            m->ownerSpkiLen = (size_t)ret;
            ret = 0;
        }
    }
    if (ret == 0) {
        m->ownerPkType = WOLFFDO_PK_SECP384R1;
        if (m->numEntries == 0) {
            memcpy(m->mfgSpki, m->ownerSpki, m->ownerSpkiLen);
            m->mfgSpkiLen = m->ownerSpkiLen;
            m->mfgPkType = m->ownerPkType;
        }
        ret = wolfFDO_KeySwInit(&m->ownerSw, &m->rng, &m->ownerKey);
    }
    if (ret == 0) {
        ret = build_ovheader(m);
    }
    return ret;
}

int mock_owner_adopt_resale(MOCK_OWNER* m)
{
    if (m->hmacNewLen == 0u) {
        return -1;
    }
    memcpy(m->guid, m->guid2, sizeof(m->guid));
    memcpy(m->hmacRaw, m->hmacNew, m->hmacNewLen);
    m->hmacRawLen = m->hmacNewLen;
    m->hmacNewLen = 0u;
    m->haveHmac = 1;
    /* the replacement voucher has no entries: the Owner is its manufacturer */
    m->numEntries = 0;
    memcpy(m->mfgSpki, m->ownerSpki, m->ownerSpkiLen);
    m->mfgSpkiLen = m->ownerSpkiLen;
    m->mfgPkType = m->ownerPkType;
    m->resale = 0;
    return build_ovheader(m);
}

int mock_owner_encrypt(MOCK_OWNER* m, const uint8_t* plain, size_t plainLen,
                       uint8_t* out, size_t outSz, size_t* outLen)
{
    if (!m->sekInit) {
        return -1;
    }
    return encrypt0(m, plain, plainLen, out, outSz, outLen);
}

int mock_owner_set_protver(MOCK_OWNER* m, uint16_t protVer)
{
    m->protVer = protVer;
    return build_ovheader(m);
}

int mock_owner_set_key(MOCK_OWNER* m, const uint8_t* der, size_t len)
{
    word32 idx = 0u;
    int ret;

    wc_ecc_free(&m->ownerKey);
    ret = wc_ecc_init(&m->ownerKey);
    if (ret == 0) {
        ret = wc_EccPrivateKeyDecode(der, &idx, &m->ownerKey, (word32)len);
    }
    if (ret == 0) {
        ret = wc_EccPublicKeyToDer(&m->ownerKey, m->ownerSpki, MOCK_SPKI_SZ, 1);
        if (ret > 0) {
            m->ownerSpkiLen = (size_t)ret;
            ret = 0;
        }
    }
    if ((ret == 0) && (m->numEntries == 0)) {
        memcpy(m->mfgSpki, m->ownerSpki, m->ownerSpkiLen);
        m->mfgSpkiLen = m->ownerSpkiLen;
        ret = build_ovheader(m);
    }
    return ret;
}

static int load_leaf(ecc_key* key, int* init, const uint8_t* der, size_t len)
{
    word32 idx = 0u;
    int ret;

    if (*init) {
        wc_ecc_free(key);
        *init = 0;
    }
    ret = wc_ecc_init(key);
    if (ret == 0) {
        *init = 1;
        ret = wc_EccPrivateKeyDecode(der, &idx, key, (word32)len);
    }
    return ret;
}

int mock_owner_delegate(MOCK_OWNER* m, const uint8_t* const* certs,
                        const size_t* lens, size_t count,
                        const uint8_t* leafKey, size_t leafKeyLen)
{
    size_t i;

    if (count > WOLFFDO_MAX_DELEGATE_CERTS) {
        return -1;
    }
    for (i = 0u; i < count; i++) {
        m->onbCert[i] = certs[i];
        m->onbCertLen[i] = lens[i];
    }
    m->onbCount = count;
    return load_leaf(&m->onbLeafKey, &m->onbLeafInit, leafKey, leafKeyLen);
}

int mock_owner_rv_delegate(MOCK_OWNER* m, const uint8_t* const* certs,
                           const size_t* lens, size_t count,
                           const uint8_t* leafKey, size_t leafKeyLen)
{
    size_t i;

    if (count > WOLFFDO_MAX_DELEGATE_CERTS) {
        return -1;
    }
    for (i = 0u; i < count; i++) {
        m->rvCert[i] = certs[i];
        m->rvCertLen[i] = lens[i];
    }
    m->rvCount = count;
    return load_leaf(&m->rvLeafKey, &m->rvLeafInit, leafKey, leafKeyLen);
}

void mock_owner_free(MOCK_OWNER* m)
{
    if (m->onbLeafInit) {
        wc_ecc_free(&m->onbLeafKey);
    }
    if (m->rvLeafInit) {
        wc_ecc_free(&m->rvLeafKey);
    }
    if (m->sekInit) {
        wc_CoseKey_Free(&m->sekKey);
    }
#ifndef NO_RSA
    if (m->ownerRsaInit) {
        wc_FreeRsaKey(&m->ownerRsa);
    }
#endif
    wc_ecc_free(&m->mfgKey);
    wc_ecc_free(&m->midKey);
    wc_ecc_free(&m->ownerKey);
    wc_ecc_free(&m->otherKey);
    wc_FreeRng(&m->rng);
}
