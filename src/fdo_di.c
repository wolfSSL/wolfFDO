/* fdo_di.c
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


int wolfFDO_OvHeaderDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_OVHEADER* hdr)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint64_t v = 0u;
    const uint8_t* p = NULL;
    size_t pLen = 0u;

    if ((ctx != NULL) && (hdr != NULL)) {
        memset(hdr, 0, sizeof(*hdr));
        ret = wolfFDO_CborExpectArray(ctx, 6u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &v));
            if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFu)) {
                ret = WOLFFDO_E_CBOR;
            }
            hdr->protVer = (uint16_t)v;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &p, &pLen));
            if ((ret == WOLFFDO_SUCCESS) && (pLen != WOLFFDO_GUID_SZ)) {
                ret = WOLFFDO_E_CBOR;
            }
            hdr->guid = p;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_SkipItem(ctx, &hdr->rvInfo,
                                            &hdr->rvInfoLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(ctx, &hdr->deviceInfo,
                                              &hdr->deviceInfoLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            size_t start = ctx->idx;
            ret = wolfFDO_PubKeyDecode(ctx, &hdr->pubKey);
            hdr->pubKeyRaw = ctx->cbuf + start;
            hdr->pubKeyRawLen = ctx->idx - start;
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (wolfFDO_CborIsNull(ctx)) {
                ret = wolfFDO_CborDecodeNull(ctx);
            }
            else {
                ret = wolfFDO_HashDecode(ctx, &hdr->certChainHash);
                hdr->haveCertChainHash = 1;
            }
        }
    }
    return ret;
}

static int32_t hash_for_hmac(int32_t hmacType)
{
    return (hmacType == WOLFFDO_HMAC_SHA384) ? WOLFFDO_HASH_SHA384
                                             : WOLFFDO_HASH_SHA256;
}

int wolfFDO_DiRun(WOLFFDO_HTTP* http, const WOLFFDO_DI_PARAMS* params,
               const WOLFFDO_KEY_CB* key, void* keyCtx, WOLFFDO_CRED* cred,
               uint8_t* buf, size_t bufSz, WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX inner;
    WOLFFDO_OVHEADER hdr;
    WOLFFDO_HASH hmac;
    size_t mark = 0u;
    size_t respLen = 0u;
    uint8_t stage = 0u;
    uint16_t ver;
    int32_t hmacType;
    int v11;

    if ((http != NULL) && (params != NULL) && (key != NULL) &&
        (key->hmacGen != NULL) && (key->hmac != NULL) && (cred != NULL) &&
        (buf != NULL)) {
        if (em != NULL) {
            memset(em, 0, sizeof(*em));
        }
        memset(cred, 0, sizeof(*cred));
        ver = (params->protVer != 0u) ? params->protVer : WOLFFDO_PROTVER;
        v11 = (ver == WOLFFDO_PROTVER_11);
        hmacType = (params->hmacType != 0) ? params->hmacType
                                           : WOLFFDO_HMAC_TYPE;
#ifdef WOLFFDO_NO_PROTO_11
        if (v11) {
            return WOLFFDO_E_UNSUPPORTED;
        }
#endif
        wolfFDO_HttpSetProtVer(http, ver);

        /* DI.AppStart = [CapabilityFlags, VendorCapFlags, DeviceMfgInfo];
         * FDO 1.1: [DeviceMfgInfo] */
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, buf, bufSz));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx,
                                                           v11 ? 1u : 3u));
        }
        if ((ret == WOLFFDO_SUCCESS) && !v11) {
            ret = wolfFDO_PutCapFlags(&ctx, params->capFlags,
                                      params->capFlagsLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (params->mfgInfo == NULL) {
                ret = wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
            }
            else {
                ret = wolfFDO_CborWrapBegin(&ctx, &mark);
                if (ret == WOLFFDO_SUCCESS) {
                    ret = wolfFDO_CborEncodeRaw(&ctx, params->mfgInfo,
                                                params->mfgInfoLen);
                }
                if (ret == WOLFFDO_SUCCESS) {
                    ret = wolfFDO_CborWrapEnd(&ctx, mark);
                }
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_PostExpect(http, WOLFFDO_MSG_DI_APPSTART, buf, bufSz,
                                     ctx.idx, WOLFFDO_MSG_DI_SETCRED, &respLen,
                                     em, &stage);
        }

        /* DI.SetCredentials = [CapabilityFlags, VendorCapFlags,
         * bstr .cbor OVHeader]; FDO 1.1: [bstr .cbor OVHeader] */
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_OpenReply(&ctx, buf, respLen, v11 ? 1u : 3u, !v11);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborOpenBstr(&ctx, &inner);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_OvHeaderDecode(&inner, &hdr);
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((hdr.deviceInfoLen > WOLFFDO_MAX_DEVINFO_SZ) ||
             (hdr.rvInfoLen > WOLFFDO_MAX_RVINFO_SZ))) {
            ret = WOLFFDO_E_LIMIT;
        }
        /* the manufacturer answers in the version that was asked for */
        if ((ret == WOLFFDO_SUCCESS) && (hdr.protVer != ver)) {
            ret = WOLFFDO_E_PROTOCOL;
        }

        /* new HMAC secret, HMAC over the OVHeader bytes */
        if (ret == WOLFFDO_SUCCESS) {
            if (key->hmacGen(keyCtx, hmacType, NULL, 0u,
                             cred->hmacRef, sizeof(cred->hmacRef),
                             &cred->hmacRefLen) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (key->hmac(keyCtx, hmacType, cred->hmacRef,
                          cred->hmacRefLen, inner.cbuf, inner.bufSz,
                          &hmac) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            cred->active = 1;
            cred->protVer = hdr.protVer;
            cred->hmacType = hmacType;
            cred->deviceInfoLen = hdr.deviceInfoLen;
            memcpy(cred->deviceInfo, hdr.deviceInfo, hdr.deviceInfoLen);
            memcpy(cred->guid, hdr.guid, WOLFFDO_GUID_SZ);
            cred->rvInfoLen = hdr.rvInfoLen;
            memcpy(cred->rvInfo, hdr.rvInfo, hdr.rvInfoLen);
            ret = wolfFDO_Hash(hash_for_hmac(hmacType), hdr.pubKeyRaw,
                               hdr.pubKeyRawLen, &cred->pubKeyHash);
        }

        /* DI.SetHMAC = [Hmac] */
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, buf, bufSz));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 1u));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashEncode(&ctx, &hmac);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_PostExpect(http, WOLFFDO_MSG_DI_SETHMAC, buf, bufSz,
                                     ctx.idx, WOLFFDO_MSG_DI_DONE, &respLen,
                                     em, &stage);
        }
        if (ret != WOLFFDO_SUCCESS) {
            WOLFFDO_LOG("di", stage, ret);
            wolfFDO_SendError(http, ret, stage, buf, bufSz);
            wolfFDO_Zero(cred, sizeof(*cred));
        }
    }
    return ret;
}
