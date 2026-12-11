/* fdo_to2_v11.c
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

/* Transfer Ownership 2 for an FDO 1.1 credential: HelloDevice(60),
 * ProveOVHdr(61) with the Owner key and nonce in its unprotected header,
 * the voucher entries, ProveDevice(64) with the setup nonce in the token's
 * unprotected header, SetupDevice(65), DeviceServiceInfoReady(66), the
 * ServiceInfo rounds and Done(70)/Done2(71). No domain tags, the Owner
 * sends its key exchange parameter first, and credential reuse is a
 * SetupDevice that returns the same GUID, RendezvousInfo and Owner key. */

#include <string.h>
#include "fdo_to2_internal.h"

#ifndef WOLFFDO_NO_PROTO_11

const WOLFFDO_TO2_PROTO wolfFDO_To2Proto11 = {
    WOLFFDO_MSG11_TO2_GET_OVENTRY, WOLFFDO_MSG11_TO2_OVENTRY,
    WOLFFDO_MSG11_TO2_DEV_SVCINFO, WOLFFDO_MSG11_TO2_OWNER_SVCINFO,
    1u, 2u, NULL
};

/* TO2.HelloDevice = [maxDeviceMessageSize, Guid, NonceTO2ProveOV,
 * kexSuiteName, cipherSuite, eASigInfo]; both hashes of the message are
 * kept for the Owner's HelloDeviceHash. */
static int hello11(WOLFFDO_TO2* t, size_t* respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_SIGINFO si;

    t->kexSuite = (t->cfg->kexSuite != 0) ? t->cfg->kexSuite
                                             : WOLFFDO_KEX_ECDH256;
    t->cipher = (t->cfg->cipher != 0) ? t->cfg->cipher
                                         : WOLFFDO_CIPHER_A128GCM;
    t->sekLen = (t->cipher == WOLFFDO_CIPHER_A256GCM) ? 32u : 16u;
    if ((t->kexSuite != WOLFFDO_KEX_ECDH256) &&
        (t->kexSuite != WOLFFDO_KEX_ECDH384) &&
        (t->kexSuite != WOLFFDO_KEX_DHKEXID14) &&
        (t->kexSuite != WOLFFDO_KEX_DHKEXID15)) {
        /* 1.1 has no post-quantum suite: ECDH256 unless the configuration
         * insists on the suite it named */
        if (t->cfg->requireKexSuite) {
            return WOLFFDO_E_UNSUPPORTED;
        }
        t->kexSuite = WOLFFDO_KEX_ECDH256;
    }
    ret = (wc_RNG_GenerateBlock(t->rng, t->nonceProveOv,
                                (word32)sizeof(t->nonceProveOv)) == 0)
              ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf, t->bufSz));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 6u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, (t->half > TO2_MAX_U16)
                                                           ? TO2_MAX_U16
                                                           : t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->cred->guid,
                                                 WOLFFDO_GUID_SZ));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceProveOv,
                                                 sizeof(t->nonceProveOv)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        const char* name = wolfFDO_To2SuiteName(t->kexSuite);
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)name,
                                                 strlen(name)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx, t->cipher));
    }
    if (ret == WOLFFDO_SUCCESS) {
        si.sgType = t->sgType;
        si.info = NULL;
        si.infoLen = 0u;
        ret = wolfFDO_SigInfoEncode(&ctx, &si);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2HelloHashes(t, ctx.idx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Post(t, WOLFFDO_MSG11_TO2_HELLO_DEVICE, ctx.idx,
                              WOLFFDO_MSG11_TO2_PROVE_OVHDR, respLen);
    }
    return ret;
}

/* TO2ProveOVHdrPayload = [bstr OVHeader, NumOVEntries, HMac,
 * NonceTO2ProveOV, eBSigInfo, xAKeyExchange, HelloDeviceHash,
 * maxOwnerMessageSize]; the Owner key and NonceTO2ProveDv are the
 * unprotected headers 257 and 256 of the COSE_Sign1 around it. */
static int parse_ovhdr11(WOLFFDO_TO2* t, size_t respLen, WOLFFDO_OVHDR_VIEW* v)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* item = NULL;
    size_t itemLen = 0u;
    uint64_t u = 0u;

    ret = wolfFDO_Sign1Unprotected(t->buf, respLen, WOLFFDO_HDR11_CUPH_NONCE,
                                   &item, &itemLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, item, itemLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeFixedBstr(&ctx, t->nonceProveDv,
                                          sizeof(t->nonceProveDv));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Sign1Unprotected(t->buf, respLen,
                                       WOLFFDO_HDR11_CUPH_OWNER_KEY,
                                       &v->ownerRaw, &v->ownerRawLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, v->ownerRaw,
                                                  v->ownerRawLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_PubKeyDecode(&ctx, &v->ownerPk);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Sign1Payload(t->buf, respLen, &payload, &payloadLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 8u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2OvHdrPrefix(t, &ctx, v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* eBSigInfo */
        ret = wolfFDO_CborErr(wc_CBOR_Skip(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &v->xB, &v->xBLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2CheckHelloHash(t, &ctx, NULL);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &u));
        t->maxOwnerMsgSz = (size_t)u;
    }
    if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != payloadLen)) {
        ret = WOLFFDO_E_CBOR;
    }
    return ret;
}

static int prove_ovhdr11(WOLFFDO_TO2* t, size_t respLen)
{
    int ret;
    WOLFFDO_OVHDR_VIEW v;

    memset(&v, 0, sizeof(v));
    ret = parse_ovhdr11(t, respLen, &v);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2CheckHeader(t, &v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_VerifyKeyLoad(&v.ownerPk, &t->vk);
    }
#ifdef WOLFFDO_HAVE_BMO
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KeepOwner(t, &v.ownerPk);
    }
#endif
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Verify(t, &t->vk, NULL, t->buf, respLen);
    }
    if ((ret == WOLFFDO_SUCCESS) && (t->to1d != NULL)) {
        ret = wolfFDO_To2Verify(t, &t->vk, NULL, t->to1d, t->to1dLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2OwnerAnchors(t, &v);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2ChainAnchors(t, &v);
    }
    if ((ret == WOLFFDO_SUCCESS) && (v.xBLen > sizeof(t->peerParam))) {
        ret = WOLFFDO_E_LIMIT;
    }
    if (ret == WOLFFDO_SUCCESS) {
        /* the Owner's parameter outlives the message buffer */
        memcpy(t->peerParam, v.xB, v.xBLen);
        t->peerParamLen = v.xBLen;
    }
    return ret;
}

/* TO2.ProveDevice = EAT with EAT-NONCE = NonceTO2ProveDv and EAT-FDO =
 * [xBKeyExchange], EUPHNonce = NonceTO2SetupDv in the unprotected header.
 * The session key is derived before the reply, which is encrypted. */
static int prove_device11(WOLFFDO_TO2* t, size_t* respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_EAT_CLAIMS claims;
    uint8_t unprot[4 + WOLFFDO_NONCE_SZ + 2];
    size_t xBLen = 0u;
    size_t unprotLen = 0u;
    size_t claimsLen = 0u;
    size_t fdoLen = 0u;
    size_t mark = 0u;
    uint8_t* fdo = t->buf + t->half;

    ret = (wc_RNG_GenerateBlock(t->rng, t->nonceSetupDv,
                                (word32)sizeof(t->nonceSetupDv)) == 0)
              ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    /* EAT-FDO = [xB], built in the upper half with the key exchange
     * parameter written straight into its byte string */
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, fdo, t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapBegin(&ctx, &mark);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KexInit(t, fdo + ctx.idx, t->half - ctx.idx, &xBLen);
        ctx.idx += xBLen;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapEnd(&ctx, mark);
        fdoLen = ctx.idx;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2KexDerive(t, t->peerParam, t->peerParamLen,
                                   WOLFFDO_KEX_OWN_RAND_FIRST);
    }
    /* the claims follow it there */
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, fdo + fdoLen,
                                                  t->half - fdoLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        memset(&claims, 0, sizeof(claims));
        claims.nonce = t->nonceProveDv;
        claims.guid = t->cred->guid;
        claims.fdoPayload = fdo;
        claims.fdoPayloadLen = fdoLen;
        ret = wolfFDO_EatEncodeClaims(&ctx, &claims);
        claimsLen = ctx.idx;
    }
    /* unprotected = {-259: NonceTO2SetupDv} */
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, unprot,
                                                  sizeof(unprot)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeMapStart(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx,
                                                WOLFFDO_HDR11_EUPH_NONCE));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceSetupDv,
                                                 sizeof(t->nonceSetupDv)));
        unprotLen = ctx.idx;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Sign1Build(t->key, t->keyCtx, t->sgType,
                                 fdo + fdoLen, claimsLen, NULL, 0u, unprot,
                                 unprotLen, NULL, 0u, t->buf, t->half,
                                 &claimsLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostDecrypt(t, WOLFFDO_MSG11_TO2_PROVE_DEVICE,
                                     claimsLen, WOLFFDO_MSG11_TO2_SETUP_DEVICE,
                                     respLen);
    }
    return ret;
}

/* TO2SetupDevicePayload = [RendezvousInfo, Guid, NonceTO2SetupDv,
 * Owner2Key], signed by Owner2Key. The same GUID, RendezvousInfo and Owner
 * key mean credential reuse. */
static int setup_device11(WOLFFDO_TO2* t, size_t respLen)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    const uint8_t* rv = NULL;
    size_t rvLen = 0u;
    const uint8_t* pkRaw = NULL;
    size_t pkRawLen = 0u;
    int same;

    ret = wolfFDO_Sign1Payload(t->buf + t->half, respLen, &payload,
                               &payloadLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload, payloadLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2ParseNewCred(t, &ctx, NULL, respLen, &rv, &rvLen,
                                      &pkRaw, &pkRawLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_Hash(WOLFFDO_HASH_SHA256, pkRaw, pkRawLen, &h);
    }
    if (ret == WOLFFDO_SUCCESS) {
        same = (memcmp(t->newCred.guid, t->cred->guid, WOLFFDO_GUID_SZ) == 0) &&
               (rvLen == t->cred->rvInfoLen) &&
               (memcmp(rv, t->cred->rvInfo, rvLen) == 0) &&
               wolfFDO_CtEqual(h.val, t->ownerKeyHash, sizeof(t->ownerKeyHash));
        if (same) {
            t->disposition = WOLFFDO_DISP_CRED_REUSE;
            if (!t->cfg->allowCredReuse) {
                ret = WOLFFDO_E_CRED_REUSE;
            }
        }
        else {
            t->disposition = WOLFFDO_DISP_RESALE;
            memcpy(t->newCred.rvInfo, rv, rvLen);
            t->newCred.rvInfoLen = rvLen;
            memcpy(t->owner2Raw, pkRaw, pkRawLen);
            t->owner2RawLen = pkRawLen;
        }
    }
    return ret;
}

/* TO2.DeviceServiceInfoReady = [ReplacementHMac / null,
 * maxOwnerServiceInfoSz]; TO2.OwnerServiceInfoReady =
 * [maxDeviceServiceInfoSz / null] */
static int svcinfo_ready11(WOLFFDO_TO2* t)
{
    int ret = WOLFFDO_SUCCESS;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH hmac;
    size_t respLen = 0u;

    if (t->disposition == WOLFFDO_DISP_RESALE) {
        ret = wolfFDO_To2BuildNewCred(t, &hmac);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half,
                                                  t->half));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 2u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = (t->disposition == WOLFFDO_DISP_RESALE)
                  ? wolfFDO_HashEncode(&ctx, &hmac)
                  : wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(&ctx, t->maxOwnerSvcInfoSz));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostEnc(t, WOLFFDO_MSG11_TO2_DEV_SVCINFO_RDY, ctx.idx,
                                 WOLFFDO_MSG11_TO2_OWNER_SVCINFO_RDY, &respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, t->buf + t->half,
                                                  respLen));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 1u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2ReadMaxSvcInfo(t, &ctx);
    }
    return ret;
}

/* TO2.Done = [NonceTO2ProveDv]; TO2.Done2 = [NonceTO2SetupDv] */
static int done11(WOLFFDO_TO2* t)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    size_t respLen = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half, t->half));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 1u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, t->nonceProveDv,
                                                 sizeof(t->nonceProveDv)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2PostEnc(t, WOLFFDO_MSG11_TO2_DONE, ctx.idx,
                                 WOLFFDO_MSG11_TO2_DONE2, &respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2DoneAck(t, respLen);
    }
    return ret;
}

int wolfFDO_To2Run11(WOLFFDO_TO2* t)
{
    int ret;
    size_t respLen = 0u;

    ret = hello11(t, &respLen);
    if (ret == WOLFFDO_SUCCESS) {
        ret = prove_ovhdr11(t, respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Entries(t);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = prove_device11(t, &respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = setup_device11(t, respLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = svcinfo_ready11(t);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2SvcInfo(t);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = done11(t);
    }
    if (ret != WOLFFDO_SUCCESS) {
        WOLFFDO_LOG("to2", t->lastRecv, ret);
        wolfFDO_SendError(t->http, ret, t->lastRecv, t->buf, t->bufSz);
    }
    return ret;
}

#endif /* !WOLFFDO_NO_PROTO_11 */
