/* fdo_types.c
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
#include "fdo_internal.h"

int wolfFDO_HashLen(int32_t type)
{
    int len = 0;

    switch (type) {
        case WOLFFDO_HASH_SHA256:
        case WOLFFDO_HMAC_SHA256:
            len = 32;
            break;
#ifndef WOLFFDO_NO_SHA384
        case WOLFFDO_HASH_SHA384:
        case WOLFFDO_HMAC_SHA384:
            len = 48;
            break;
#endif
        default:
            break;
    }
    return len;
}

int wolfFDO_HashEncode(WOLFCOSE_CBOR_CTX* ctx, const WOLFFDO_HASH* h)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (h != NULL) &&
        (h->len == (size_t)wolfFDO_HashLen(h->type))) {
        ret = wc_CBOR_EncodeArrayStart(ctx, 2u);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeInt(ctx, h->type);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, h->val, h->len);
        }
        ret = wolfFDO_CborErr(ret);
    }
    return ret;
}

int wolfFDO_HashDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_HASH* h)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int64_t type = 0;
    const uint8_t* data = NULL;
    size_t dataLen = 0u;

    if ((ctx != NULL) && (h != NULL)) {
        ret = wolfFDO_CborExpectArray(ctx, 2u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(ctx, &type));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &data, &dataLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            if ((type < INT32_MIN) || (type > INT32_MAX) ||
                (wolfFDO_HashLen((int32_t)type) == 0) ||
                (dataLen != (size_t)wolfFDO_HashLen((int32_t)type))) {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
            else {
                h->type = (int32_t)type;
                h->len = dataLen;
                memcpy(h->val, data, dataLen);
            }
        }
    }
    return ret;
}

int wolfFDO_PubKeyEncode(WOLFCOSE_CBOR_CTX* ctx, const WOLFFDO_PUBKEY* pk)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (pk != NULL) && (pk->body != NULL)) {
        ret = wc_CBOR_EncodeArrayStart(ctx, 3u);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, pk->pkType);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, pk->pkEnc);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, pk->body, pk->bodyLen);
        }
        ret = wolfFDO_CborErr(ret);
    }
    return ret;
}

int wolfFDO_PubKeyDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_PUBKEY* pk)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint64_t pkType = 0u;
    uint64_t pkEnc = 0u;

    if ((ctx != NULL) && (pk != NULL)) {
        ret = wolfFDO_CborExpectArray(ctx, 3u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &pkType));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &pkEnc));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &pk->body,
                                                     &pk->bodyLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            if ((pkType > 0xFFu) || (pkEnc > WOLFFDO_PKENC_COSEKEY)) {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
            else {
                pk->pkType = (uint8_t)pkType;
                pk->pkEnc = (uint8_t)pkEnc;
            }
        }
    }
    return ret;
}

int wolfFDO_SigInfoEncode(WOLFCOSE_CBOR_CTX* ctx, const WOLFFDO_SIGINFO* si)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (si != NULL)) {
        ret = wc_CBOR_EncodeArrayStart(ctx, 2u);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeInt(ctx, si->sgType);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(ctx, si->info, si->infoLen);
        }
        ret = wolfFDO_CborErr(ret);
    }
    return ret;
}

int wolfFDO_SigInfoDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_SIGINFO* si)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int64_t sgType = 0;

    if ((ctx != NULL) && (si != NULL)) {
        ret = wolfFDO_CborExpectArray(ctx, 2u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(ctx, &sgType));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &si->info,
                                                     &si->infoLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            if ((sgType < INT32_MIN) || (sgType > INT32_MAX)) {
                ret = WOLFFDO_E_UNSUPPORTED;
            }
            else {
                si->sgType = (int32_t)sgType;
            }
        }
    }
    return ret;
}

int wolfFDO_RvInfoEncode(WOLFCOSE_CBOR_CTX* ctx, const WOLFFDO_RVINFO* rv)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t d;
    size_t i;

    if ((ctx != NULL) && (rv != NULL) &&
        (rv->count <= WOLFFDO_MAX_RVDIRECTIVES)) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(ctx, rv->count));
        for (d = 0u; (ret == WOLFFDO_SUCCESS) && (d < rv->count); d++) {
            const WOLFFDO_RVDIRECTIVE* dir = &rv->dir[d];
            if (dir->count > WOLFFDO_MAX_RVINSTR) {
                ret = WOLFFDO_E_INVALID_ARG;
                break;
            }
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(ctx, dir->count));
            for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < dir->count); i++) {
                const WOLFFDO_RVINSTR* in = &dir->instr[i];
                ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(ctx, 2u));
                if (ret == WOLFFDO_SUCCESS) {
                    ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(ctx, in->var));
                }
                if (ret == WOLFFDO_SUCCESS) {
                    ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(ctx, in->val,
                                                             in->valLen));
                }
            }
        }
    }
    return ret;
}

int wolfFDO_RvInfoDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_RVINFO* rv)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t nDir = 0u;
    size_t nInstr = 0u;
    size_t d;
    size_t i;
    uint64_t var = 0u;

    if ((ctx != NULL) && (rv != NULL)) {
        memset(rv, 0, sizeof(*rv));
        ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &nDir));
        if ((ret == WOLFFDO_SUCCESS) && (nDir > WOLFFDO_MAX_RVDIRECTIVES)) {
            ret = WOLFFDO_E_LIMIT;
        }
        for (d = 0u; (ret == WOLFFDO_SUCCESS) && (d < nDir); d++) {
            WOLFFDO_RVDIRECTIVE* dir = &rv->dir[d];
            ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &nInstr));
            if ((ret == WOLFFDO_SUCCESS) && (nInstr > WOLFFDO_MAX_RVINSTR)) {
                ret = WOLFFDO_E_LIMIT;
            }
            for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < nInstr); i++) {
                size_t nItem = 0u;
                /* [RVVariable, RVValue], or [RVVariable] for a flag such
                 * as RVBypass */
                ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(ctx, &nItem));
                if ((ret == WOLFFDO_SUCCESS) && (nItem != 1u) &&
                    (nItem != 2u)) {
                    ret = WOLFFDO_E_CBOR;
                }
                if (ret == WOLFFDO_SUCCESS) {
                    ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &var));
                }
                if ((ret == WOLFFDO_SUCCESS) && (var > 0xFFu)) {
                    ret = WOLFFDO_E_CBOR;
                }
                if (ret == WOLFFDO_SUCCESS) {
                    dir->instr[i].var = (uint8_t)var;
                    dir->instr[i].val = NULL;
                    dir->instr[i].valLen = 0u;
                    if (nItem == 2u) {
                        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx,
                                           &dir->instr[i].val,
                                           &dir->instr[i].valLen));
                    }
                }
            }
            if (ret == WOLFFDO_SUCCESS) {
                dir->count = nInstr;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            rv->count = nDir;
        }
    }
    return ret;
}

int wolfFDO_ErrMsgEncode(WOLFCOSE_CBOR_CTX* ctx, const WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (em != NULL) && (em->str != NULL)) {
        ret = wc_CBOR_EncodeArrayStart(ctx, 5u);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, em->code);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, em->prevMsg);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeTstr(ctx, (const uint8_t*)em->str, em->strLen);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            if (em->ts == 0u) {
                ret = wc_CBOR_EncodeNull(ctx);
            }
            else {
                /* UTCInt = #6.1(uint) */
                ret = wc_CBOR_EncodeTag(ctx, 1u);
                if (ret == WOLFCOSE_SUCCESS) {
                    ret = wc_CBOR_EncodeUint(ctx, em->ts);
                }
            }
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(ctx, em->cid);
        }
        ret = wolfFDO_CborErr(ret);
    }
    return ret;
}

int wolfFDO_ErrMsgDecode(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint64_t code = 0u;
    uint64_t prev = 0u;
    uint64_t tag = 0u;
    const uint8_t* str = NULL;

    if ((ctx != NULL) && (em != NULL)) {
        memset(em, 0, sizeof(*em));
        ret = wolfFDO_CborExpectArray(ctx, 5u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &code));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &prev));
        }
        if ((ret == WOLFFDO_SUCCESS) && ((code > 0xFFFFu) || (prev > 0xFFu))) {
            ret = WOLFFDO_E_CBOR;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(ctx, &str, &em->strLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            em->code = (uint16_t)code;
            em->prevMsg = (uint8_t)prev;
            em->str = (const char*)str;
            if (wolfFDO_CborIsNull(ctx)) {
                ret = wolfFDO_CborDecodeNull(ctx);
            }
            else if (wc_CBOR_PeekType(ctx) == 6u) {
                ret = wolfFDO_CborErr(wc_CBOR_DecodeTag(ctx, &tag));
                if (ret == WOLFFDO_SUCCESS) {
                    if (tag == 1u) {
                        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &em->ts));
                    }
                    else {
                        /* UTCStr and other forms are skipped */
                        ret = wolfFDO_CborErr(wc_CBOR_Skip(ctx));
                    }
                }
            }
            else {
                ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &em->ts));
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* go-fdo sends a null correlation id */
            if (wolfFDO_CborIsNull(ctx)) {
                ret = wolfFDO_CborDecodeNull(ctx);
            }
            else {
                ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(ctx, &em->cid));
            }
        }
    }
    return ret;
}

int wolfFDO_PubKeyDecodeRaw(WOLFCOSE_CBOR_CTX* ctx, WOLFFDO_PUBKEY* pk,
                            const uint8_t** raw, size_t* rawLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t start;

    if ((ctx != NULL) && (raw != NULL) && (rawLen != NULL)) {
        start = ctx->idx;
        ret = wolfFDO_PubKeyDecode(ctx, pk);
        *raw = ctx->cbuf + start;
        *rawLen = ctx->idx - start;
    }
    return ret;
}
