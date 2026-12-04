/* fdo_eat.c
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
#include <wolffdo/wolffdo.h>

int wolfFDO_EatEncodeClaims(WOLFCOSE_CBOR_CTX* ctx,
                            const WOLFFDO_EAT_CLAIMS* claims)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint8_t ueid[WOLFFDO_EAT_UEID_SZ];
    size_t count;

    if ((ctx != NULL) && (claims != NULL) && (claims->nonce != NULL) &&
        (claims->guid != NULL)) {
        count = (claims->fdoPayload != NULL) ? 3u : 2u;
        ueid[0] = WOLFFDO_EAT_UEID_RAND;
        memcpy(ueid + 1, claims->guid, WOLFFDO_GUID_SZ);
        /* keys in canonical order: 10, 256, -257 */
        ret = wc_CBOR_EncodeMapStart(ctx, count);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, WOLFFDO_EAT_NONCE);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, claims->nonce, WOLFFDO_NONCE_SZ);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, WOLFFDO_EAT_UEID);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, ueid, sizeof(ueid));
        }
        ret = (ret == WOLFCOSE_SUCCESS) ? WOLFFDO_SUCCESS : WOLFFDO_E_CBOR;
        if ((ret == WOLFFDO_SUCCESS) && (claims->fdoPayload != NULL)) {
            if (wc_CBOR_EncodeInt(ctx, WOLFFDO_EAT_FDO) != WOLFCOSE_SUCCESS) {
                ret = WOLFFDO_E_CBOR;
            }
            else {
                ret = wolfFDO_CborEncodeRaw(ctx, claims->fdoPayload,
                                            claims->fdoPayloadLen);
            }
        }
    }
    return ret;
}

int wolfFDO_EatSign(WOLFCOSE_KEY* key, int32_t alg,
                    const WOLFFDO_EAT_CLAIMS* claims, const uint8_t* aad,
                    size_t aadLen, uint8_t* payloadBuf, size_t payloadSz,
                    uint8_t* scratch, size_t scratchSz, uint8_t* out,
                    size_t outSz, size_t* outLen, WC_RNG* rng)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;

    if ((key != NULL) && (payloadBuf != NULL) && (out != NULL) &&
        (outLen != NULL)) {
        ret = wc_CBOR_EncoderInit(&ctx, payloadBuf, payloadSz);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wolfFDO_EatEncodeClaims(&ctx, claims);
        }
        if ((ret == WOLFFDO_SUCCESS) && (key->signCb != NULL)) {
            /* the key backends sign a digest: the token is built here from
             * the streamed Sig_structure, which also covers the private-use
             * HashML-DSA algorithm wolfCOSE does not know */
            ret = wolfFDO_Sign1BuildCb(key->signCb, key->signCtx, alg,
                                       payloadBuf, ctx.idx, aad, aadLen,
                                       NULL, 0u, NULL, 0u, out, outSz,
                                       outLen);
        }
        else if ((ret == WOLFFDO_SUCCESS) && (alg == WOLFFDO_SG_HMLDSA65)) {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
        else if ((ret == WOLFFDO_SUCCESS) && (scratch != NULL)) {
            ret = wc_CoseSign1_Sign_ex(key, alg, NULL, 0u, payloadBuf, ctx.idx,
                                       NULL, 0u, aad, aadLen, scratch,
                                       scratchSz, out, outSz, outLen, rng, 0u);
            if (ret != WOLFCOSE_SUCCESS) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        else if (ret == WOLFFDO_SUCCESS) {
            ret = WOLFFDO_E_INVALID_ARG;
        }
    }
    return ret;
}
