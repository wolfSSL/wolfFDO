/* fdo_to1.c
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

/* The ProveToRV EAT payload: two claims */
#define TO1_EAT_PAYLOAD_SZ  64

static int decode_addr_entry(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_RVTO2ADDR* a)
{
    int ret;
    size_t count = 0u;
    uint64_t v = 0u;

    memset(a, 0, sizeof(*a));
    ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &count));
    if ((ret == WOLFFDO_SUCCESS) && ((count < 4u) || (count > 5u))) {
        ret = WOLFFDO_E_CBOR;
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (wolfFDO_CborIsNull(ctx)) {
            ret = wolfFDO_CborDecodeNull(ctx);
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &a->ip, &a->ipLen));
            if ((ret == WOLFFDO_SUCCESS) && (a->ipLen != 4u) &&
                (a->ipLen != 16u)) {
                ret = WOLFFDO_E_CBOR;
            }
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (wolfFDO_CborIsNull(ctx)) {
            ret = wolfFDO_CborDecodeNull(ctx);
        }
        else {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(ctx,
                                                 (const uint8_t**)&a->dns,
                                                 &a->dnsLen));
        }
    }
    if ((ret == WOLFFDO_SUCCESS) && (a->ip == NULL) && (a->dns == NULL)) {
        ret = WOLFFDO_E_CBOR;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &v));
        if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFu)) {
            ret = WOLFFDO_E_CBOR;
        }
        a->port = (uint16_t)v;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &v));
        if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFu)) {
            ret = WOLFFDO_E_CBOR;
        }
        a->protocol = (uint8_t)v;
    }
    if ((ret == WOLFFDO_SUCCESS) && (count == 5u)) {
        ret = wolfFDO_CborErr(wc_CBOR_Skip(ctx));
    }
    return ret;
}

int wolfFDO_To1dDecode(const uint8_t* to1d, size_t to1dLen, WOLFFDO_TO1D* out)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX inner;
    WOLFFDO_RVTO2ADDR spare;
    const uint8_t* payload = NULL;
    size_t payloadLen = 0u;
    size_t count = 0u;
    size_t items = 0u;
    size_t i;

    if ((to1d != NULL) && (out != NULL)) {
        memset(out, 0, sizeof(*out));
        ret = wolfFDO_Sign1Payload(to1d, to1dLen, &payload, &payloadLen);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, payload,
                                                      payloadLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &items));
            if ((ret == WOLFFDO_SUCCESS) && (items != 2u) && (items != 3u)) {
                ret = WOLFFDO_E_CBOR;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &count));
            if ((ret == WOLFFDO_SUCCESS) && (count == 0u)) {
                ret = WOLFFDO_E_CBOR;
            }
        }
        /* keep the first WOLFFDO_MAX_RVTO2ADDR entries, parse the rest */
        for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
            if (i < WOLFFDO_MAX_RVTO2ADDR) {
                ret = decode_addr_entry(&ctx, &out->addr[i]);
                out->count = i + 1u;
            }
            else {
                ret = decode_addr_entry(&ctx, &spare);
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashDecode(&ctx, &out->to0dHash);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = (items == 3u) ? wolfFDO_CborOpenBstr(&ctx, &inner)
                                : WOLFFDO_SUCCESS;
        }
        if ((ret == WOLFFDO_SUCCESS) && (items == 3u)) {
            out->haveDelegate = !wolfFDO_CborIsNull(&inner);
            if (out->haveDelegate) {
                ret = wolfFDO_DelegateChainDecode(&inner, &out->delegate);
            }
        }
        if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != ctx.bufSz)) {
            ret = WOLFFDO_E_CBOR;
        }
    }
    return ret;
}

int wolfFDO_To1Run(WOLFFDO_HTTP* http, const WOLFFDO_TO1_PARAMS* params,
                const WOLFFDO_CRED* cred, WOLFCOSE_KEY* devKey, WC_RNG* rng,
                uint8_t* buf, size_t bufSz, uint8_t* to1d, size_t to1dSz,
                size_t* to1dLen, WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_EAT_CLAIMS claims;
    uint8_t nonce[WOLFFDO_NONCE_SZ];
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t payload[TO1_EAT_PAYLOAD_SZ];
    size_t aadLen = 0u;
    size_t msgLen = 0u;
    size_t respLen = 0u;
    uint8_t stage = 0u;
    uint64_t v = 0u;
    uint16_t ver;
    int32_t sgType;
    int v11;
    size_t count = 0u;
    const uint8_t* blob = NULL;
    size_t blobLen = 0u;

    if ((http != NULL) && (params != NULL) && (cred != NULL) &&
        (devKey != NULL) && (buf != NULL) && (to1d != NULL) &&
        (to1dLen != NULL)) {
        if (em != NULL) {
            memset(em, 0, sizeof(*em));
        }
        ver = (params->protVer != 0u) ? params->protVer : WOLFFDO_PROTVER;
        v11 = (ver == WOLFFDO_PROTVER_11);
        sgType = (params->sgType != 0) ? params->sgType : WOLFFDO_SG_TYPE;
#ifdef WOLFFDO_NO_PROTO_11
        if (v11) {
            return WOLFFDO_E_UNSUPPORTED;
        }
#endif
        wolfFDO_HttpSetProtVer(http, ver);

        /* TO1.HelloRV = [CapabilityFlags, VendorCapFlags, Guid];
         * FDO 1.1: [Guid, eASigInfo] */
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, buf, bufSz));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx,
                                                           v11 ? 2u : 3u));
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_PutCapFlags(&ctx, params->capFlags,
                                      params->capFlagsLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, cred->guid,
                                                     WOLFFDO_GUID_SZ));
        }
        if ((ret == WOLFFDO_SUCCESS) && v11) {
            WOLFFDO_SIGINFO si;
            si.sgType = sgType;
            si.info = NULL;
            si.infoLen = 0u;
            ret = wolfFDO_SigInfoEncode(&ctx, &si);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_PostExpect(http, WOLFFDO_MSG_TO1_HELLO_RV, buf, bufSz,
                                     ctx.idx, WOLFFDO_MSG_TO1_HELLO_RV_ACK,
                                     &respLen, em, &stage);
        }

        /* TO1.HelloRVAck = [CapabilityFlags, VendorCapFlags, NonceTO1Proof];
         * FDO 1.1: [NonceTO1Proof, eBSigInfo] */
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_OpenReply(&ctx, buf, respLen, v11 ? 2u : 3u, !v11);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborDecodeFixedBstr(&ctx, nonce, sizeof(nonce));
        }

        /* TO1.ProveToRV = EAToken with EAT-NONCE = NonceTO1Proof; the domain
         * tag is 2.0 only */
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_TO_RV, aad,
                                          sizeof(aad), &aadLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            memset(&claims, 0, sizeof(claims));
            claims.nonce = nonce;
            claims.guid = cred->guid;
            ret = wolfFDO_EatSign(devKey, sgType, &claims,
                                  (aadLen > 0u) ? aad : NULL, aadLen,
                                  payload, sizeof(payload), NULL, 0u, buf,
                                  bufSz, &msgLen, rng);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_PostExpect(http, WOLFFDO_MSG_TO1_PROVE_TO_RV, buf,
                                     bufSz, msgLen, WOLFFDO_MSG_TO1_RV_REDIRECT,
                                     &respLen, em, &stage);
        }

        /* TO1.RVRedirect = [numTo1ds, idxTo1ds, [to1d...]]; without
         * Delegation there is exactly one blob and it is the one used.
         * FDO 1.1: the blob itself. */
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, buf, respLen));
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_CborExpectArray(&ctx, 3u);
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
            if ((ret == WOLFFDO_SUCCESS) && (v == 0u)) {
                ret = WOLFFDO_E_PROTOCOL;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
            if ((ret == WOLFFDO_SUCCESS) && (v != 0u)) {
                ret = WOLFFDO_E_PROTOCOL;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &count));
            if ((ret == WOLFFDO_SUCCESS) && (count == 0u)) {
                ret = WOLFFDO_E_PROTOCOL;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_SkipItem(&ctx, &blob, &blobLen));
        }
        if ((ret == WOLFFDO_SUCCESS) && (blobLen > to1dSz)) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(to1d, blob, blobLen);
            *to1dLen = blobLen;
        }
        else {
            WOLFFDO_LOG("to1", stage, ret);
            wolfFDO_SendError(http, ret, stage, buf, bufSz);
        }
    }
    return ret;
}
