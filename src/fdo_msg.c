/* fdo_msg.c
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

int wolfFDO_CborErr(int ret)
{
    return (ret == WOLFCOSE_SUCCESS) ? WOLFFDO_SUCCESS : WOLFFDO_E_CBOR;
}

int wolfFDO_StrIs(const char* msg, size_t msgLen, const char* want)
{
    return (strlen(want) == msgLen) && (memcmp(msg, want, msgLen) == 0);
}

int wolfFDO_PutCapFlags(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* capFlags,
                        size_t len)
{
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(ctx, capFlags, len));
    if (ret == WOLFFDO_SUCCESS) {
        /* VendorCapFlags: none */
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(ctx, 0u));
    }
    return ret;
}

int wolfFDO_OpenReply(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* buf, size_t len,
                      size_t count, int skipCap)
{
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(ctx, buf, len));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(ctx, count);
    }
    if ((ret == WOLFFDO_SUCCESS) && skipCap) {
        ret = wolfFDO_SkipCapFlags(ctx);
    }
    return ret;
}

int wolfFDO_ModuleErr(int ret)
{
    if (ret == 0) {
        return WOLFFDO_SUCCESS;
    }
    return ((ret <= WOLFFDO_E_INVALID_ARG) && (ret >= WOLFFDO_E_LAST))
               ? ret : WOLFFDO_E_PROTOCOL;
}

#ifndef WOLFFDO_NO_ERROR_STRINGS
const char* wolfFDO_ErrorString(int ret)
{
    const char* s;

    switch (ret) {
        case WOLFFDO_SUCCESS:        s = "success";                      break;
        case WOLFFDO_E_INVALID_ARG:  s = "invalid argument";             break;
        case WOLFFDO_E_BUFFER_SMALL: s = "buffer too small";             break;
        case WOLFFDO_E_CBOR:         s = "CBOR encoding";                break;
        case WOLFFDO_E_UNSUPPORTED:  s = "not supported";                break;
        case WOLFFDO_E_CRYPTO:       s = "cryptographic operation";      break;
        case WOLFFDO_E_LIMIT:        s = "size limit";                   break;
        case WOLFFDO_E_NET:          s = "network";                      break;
        case WOLFFDO_E_HTTP:         s = "HTTP";                         break;
        case WOLFFDO_E_NOT_FOUND:    s = "not found";                    break;
        case WOLFFDO_E_STORAGE:      s = "storage";                      break;
        case WOLFFDO_E_PEER:         s = "error message from the server"; break;
        case WOLFFDO_E_PROTOCOL:     s = "protocol";                     break;
        case WOLFFDO_E_CRED_REUSE:   s = "credential reuse refused";     break;
        case WOLFFDO_E_INACTIVE:     s = "FDO disabled on this device";  break;
        case WOLFFDO_E_DELEGATE:     s = "delegate not permitted";       break;
        case WOLFFDO_E_BUILD:        s = "library build mismatch";       break;
        case WOLFFDO_E_VOUCHER:      s = "ownership voucher rejected";   break;
        default:                     s = "unknown";                      break;
    }
    return s;
}
#endif

static WOLFFDO_LOG_CB logCb;
static void* logCtx;

void wolfFDO_SetLogCb(WOLFFDO_LOG_CB cb, void* ctx)
{
    logCb = cb;
    logCtx = ctx;
}

#ifdef WOLFFDO_DEBUG
void wolfFDO_Log(const char* where, int code, int ret)
{
    if (logCb != NULL) {
        logCb(logCtx, where, code, ret);
    }
}
#endif

int wolfFDO_SkipCapFlags(WOLFCOSE_CBOR_CTX* ctx)
{
    int ret;
    const uint8_t* p = NULL;
    size_t pLen = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(ctx, &p, &pLen));
    if ((ret == WOLFFDO_SUCCESS) && (pLen > WOLFFDO_MAX_CAPFLAGS_SZ)) {
        ret = WOLFFDO_E_LIMIT;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_Skip(ctx));
    }
    return ret;
}

#ifndef WOLFFDO_NO_ERROR_REPORT
static int error_is_local(int ret)
{
    return (ret != WOLFFDO_SUCCESS) && (ret != WOLFFDO_E_PEER) &&
           (ret != WOLFFDO_E_NET) && (ret != WOLFFDO_E_HTTP);
}

static const struct {
    int         ret;
    uint16_t    code;
    const char* str;
} errorMap[] = {
    { WOLFFDO_E_CBOR,         WOLFFDO_EC_MESSAGE_BODY_ERROR,
      "message body error" },
    { WOLFFDO_E_LIMIT,        WOLFFDO_EC_MESSAGE_BODY_ERROR,
      "message too large" },
    { WOLFFDO_E_BUFFER_SMALL, WOLFFDO_EC_MESSAGE_BODY_ERROR,
      "message too large" },
    { WOLFFDO_E_UNSUPPORTED,  WOLFFDO_EC_INVALID_MESSAGE_ERROR,
      "unsupported option" },
    { WOLFFDO_E_CRED_REUSE,   WOLFFDO_EC_CRED_REUSE_ERROR,
      "credential reuse not allowed" },
    { WOLFFDO_E_DELEGATE,     WOLFFDO_EC_DELEGATE_NOT_PERMITTED,
      "delegate not permitted" },
    { WOLFFDO_E_VOUCHER,      WOLFFDO_EC_INVALID_OWNERSHIP_VOUCHER,
      "ownership voucher rejected" },
    { WOLFFDO_E_STORAGE,      WOLFFDO_EC_INTERNAL_SERVER_ERROR,
      "device storage error" },
};

void wolfFDO_SendError(WOLFFDO_HTTP* http, int ret, uint8_t prevMsg,
                       uint8_t* buf, size_t bufSz)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_ERRMSG em;
    size_t respLen = 0u;
    uint8_t respType = 0u;
    size_t i;

    if ((prevMsg == 0u) || !error_is_local(ret)) {
        return;
    }
    memset(&em, 0, sizeof(em));
    em.prevMsg = prevMsg;
    em.code = WOLFFDO_EC_INVALID_MESSAGE_ERROR;
    em.str = "verification failed";
    for (i = 0u; i < (sizeof(errorMap) / sizeof(errorMap[0])); i++) {
        if (errorMap[i].ret == ret) {
            em.code = errorMap[i].code;
            em.str = errorMap[i].str;
            break;
        }
    }
    em.strLen = strlen(em.str);
    WOLFFDO_LOG("send error", em.code, ret);
    if ((wc_CBOR_EncoderInit(&ctx, buf, bufSz) == WOLFCOSE_SUCCESS) &&
        (wolfFDO_ErrMsgEncode(&ctx, &em) == WOLFFDO_SUCCESS)) {
        (void)wolfFDO_HttpPost(http, WOLFFDO_MSG_ERROR, buf, bufSz, ctx.idx,
                               &respLen, &respType);
    }
}
#endif /* !WOLFFDO_NO_ERROR_REPORT */

int wolfFDO_CheckResponse(uint8_t respType, uint8_t want, const uint8_t* buf,
                          size_t respLen, WOLFFDO_ERRMSG* em)
{
    int ret = WOLFFDO_SUCCESS;
    WOLFCOSE_CBOR_CTX ctx;

    if (respType == WOLFFDO_MSG_ERROR) {
        if ((em != NULL) &&
            (wc_CBOR_DecoderInit(&ctx, buf, respLen) == WOLFCOSE_SUCCESS)) {
            (void)wolfFDO_ErrMsgDecode(&ctx, em);
            WOLFFDO_LOG("peer error", em->code, em->prevMsg);
        }
        ret = WOLFFDO_E_PEER;
    }
    else if (respType != want) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    return ret;
}

int wolfFDO_PostExpect(WOLFFDO_HTTP* http, uint8_t type, uint8_t* buf,
                       size_t bufSz, size_t len, uint8_t want,
                       size_t* respLen, WOLFFDO_ERRMSG* em, uint8_t* stage)
{
    int ret;
    uint8_t respType = 0u;

    ret = wolfFDO_HttpPost(http, type, buf, bufSz, len, respLen, &respType);
    WOLFFDO_LOG("post", type, ret);
    if (ret == WOLFFDO_SUCCESS) {
        WOLFFDO_LOG("reply", respType, (int)*respLen);
        if (stage != NULL) {
            *stage = respType;
        }
        ret = wolfFDO_CheckResponse(respType, want, buf, *respLen, em);
    }
    return ret;
}
