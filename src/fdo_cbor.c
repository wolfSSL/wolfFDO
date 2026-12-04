/* fdo_cbor.c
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

/* Room reserved for a byte string or array header while its contents are
 * encoded in place: 1 byte initial plus a 4 byte length. */
#define WRAP_RESERVE 5u
#define CBOR_MAJOR_BSTR  0x40u
#define CBOR_MAJOR_ARRAY 0x80u

int wolfFDO_CborWrapBegin(WOLFCOSE_CBOR_CTX* ctx, size_t* mark)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (ctx->buf != NULL) && (mark != NULL)) {
        if ((ctx->bufSz - ctx->idx) < WRAP_RESERVE) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        else {
            *mark = ctx->idx;
            ctx->idx += WRAP_RESERVE;
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}

/* The header of major type major with argument n; returns its length. */
static size_t cbor_head(uint8_t* hdr, uint8_t major, size_t n)
{
    size_t hdrLen;

    if (n < 24u) {
        hdr[0] = (uint8_t)(major | n);
        hdrLen = 1u;
    }
    else if (n <= 0xFFu) {
        hdr[0] = (uint8_t)(major | 24u);
        hdr[1] = (uint8_t)n;
        hdrLen = 2u;
    }
    else if (n <= 0xFFFFu) {
        hdr[0] = (uint8_t)(major | 25u);
        hdr[1] = (uint8_t)(n >> 8);
        hdr[2] = (uint8_t)n;
        hdrLen = 3u;
    }
    else {
        hdr[0] = (uint8_t)(major | 26u);
        hdr[1] = (uint8_t)(n >> 24);
        hdr[2] = (uint8_t)(n >> 16);
        hdr[3] = (uint8_t)(n >> 8);
        hdr[4] = (uint8_t)n;
        hdrLen = 5u;
    }
    return hdrLen;
}

int wolfFDO_CborBstrHead(WOLFCOSE_CBOR_CTX* ctx, size_t len)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint8_t hdr[WRAP_RESERVE];
    size_t hdrLen;

    if ((ctx != NULL) && (ctx->buf != NULL)) {
        hdrLen = cbor_head(hdr, CBOR_MAJOR_BSTR, len);
        ret = wolfFDO_CborEncodeRaw(ctx, hdr, hdrLen);
    }
    return ret;
}

/* Write the header for n at mark, closing up the reserved room. */
static int wrap_close(WOLFCOSE_CBOR_CTX* ctx, size_t mark, uint8_t major,
                      size_t n)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t len;
    size_t hdrLen;
    uint8_t hdr[WRAP_RESERVE];

    if ((ctx != NULL) && (ctx->buf != NULL) &&
        (ctx->idx >= (mark + WRAP_RESERVE))) {
        len = ctx->idx - mark - WRAP_RESERVE;
        hdrLen = cbor_head(hdr, major, n);
        if (hdrLen < WRAP_RESERVE) {
            memmove(ctx->buf + mark + hdrLen, ctx->buf + mark + WRAP_RESERVE,
                    len);
            ctx->idx -= (WRAP_RESERVE - hdrLen);
        }
        memcpy(ctx->buf + mark, hdr, hdrLen);
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

int wolfFDO_CborWrapEnd(WOLFCOSE_CBOR_CTX* ctx, size_t mark)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (ctx->idx >= (mark + WRAP_RESERVE))) {
        ret = wrap_close(ctx, mark, CBOR_MAJOR_BSTR,
                         ctx->idx - mark - WRAP_RESERVE);
    }
    return ret;
}

int wolfFDO_CborArrayBegin(WOLFCOSE_CBOR_CTX* ctx, size_t* mark)
{
    return wolfFDO_CborWrapBegin(ctx, mark);
}

int wolfFDO_CborArrayEnd(WOLFCOSE_CBOR_CTX* ctx, size_t mark, size_t count)
{
    return wrap_close(ctx, mark, CBOR_MAJOR_ARRAY, count);
}

int wolfFDO_CborOpenBstr(WOLFCOSE_CBOR_CTX* ctx, WOLFCOSE_CBOR_CTX* inner)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    const uint8_t* data = NULL;
    size_t dataLen = 0u;

    if ((ctx != NULL) && (inner != NULL)) {
        ret = wc_CBOR_DecodeBstr(ctx, &data, &dataLen);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_DecoderInit(inner, data, dataLen);
        }
        if (ret != WOLFCOSE_SUCCESS) {
            ret = WOLFFDO_E_CBOR;
        }
    }
    return ret;
}

int wolfFDO_CborEncodeRaw(WOLFCOSE_CBOR_CTX* ctx, const uint8_t* data,
                          size_t len)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (ctx->buf != NULL) &&
        ((data != NULL) || (len == 0u))) {
        if ((ctx->bufSz - ctx->idx) < len) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        else {
            memcpy(ctx->buf + ctx->idx, data, len);
            ctx->idx += len;
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}

int wolfFDO_CborDecodeBool(WOLFCOSE_CBOR_CTX* ctx, int* val)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_ITEM item;

    if ((ctx != NULL) && (val != NULL)) {
        ret = wc_CBOR_DecodeHead(ctx, &item);
        if ((ret == WOLFCOSE_SUCCESS) && (item.majorType == 7u) &&
            ((item.val == 20u) || (item.val == 21u))) {
            *val = (item.val == 21u) ? 1 : 0;
            ret = WOLFFDO_SUCCESS;
        }
        else {
            ret = WOLFFDO_E_CBOR;
        }
    }
    return ret;
}

int wolfFDO_CborDecodeNull(WOLFCOSE_CBOR_CTX* ctx)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_ITEM item;

    if (ctx != NULL) {
        ret = wc_CBOR_DecodeHead(ctx, &item);
        if ((ret == WOLFCOSE_SUCCESS) && (item.majorType == 7u) &&
            (item.val == 22u)) {
            ret = WOLFFDO_SUCCESS;
        }
        else {
            ret = WOLFFDO_E_CBOR;
        }
    }
    return ret;
}

int wolfFDO_CborIsNull(const WOLFCOSE_CBOR_CTX* ctx)
{
    int ret = 0;

    if ((ctx != NULL) && (ctx->cbuf != NULL) && (ctx->idx < ctx->bufSz)) {
        ret = (ctx->cbuf[ctx->idx] == 0xF6u) ? 1 : 0;
    }
    return ret;
}

int wolfFDO_CborExpectArray(WOLFCOSE_CBOR_CTX* ctx, size_t count)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t got = 0u;

    if (ctx != NULL) {
        ret = wc_CBOR_DecodeArrayStart(ctx, &got);
        if ((ret != WOLFCOSE_SUCCESS) || (got != count)) {
            ret = WOLFFDO_E_CBOR;
        }
        else {
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}

int wolfFDO_CborDecodeFixedBstr(WOLFCOSE_CBOR_CTX* ctx, uint8_t* out,
                                size_t sz)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    const uint8_t* data = NULL;
    size_t dataLen = 0u;

    if ((ctx != NULL) && (out != NULL)) {
        ret = wc_CBOR_DecodeBstr(ctx, &data, &dataLen);
        if ((ret != WOLFCOSE_SUCCESS) || (dataLen != sz)) {
            ret = WOLFFDO_E_CBOR;
        }
        else {
            memcpy(out, data, sz);
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}
