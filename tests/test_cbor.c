/* test_cbor.c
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

#include "test_suite.h"

/* bstr .cbor [1, 2] encodes as 43 82 01 02 */
static int test_wrap_short(void)
{
    uint8_t buf[16];
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    static const uint8_t expect[] = { 0x43, 0x82, 0x01, 0x02 };

    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborWrapBegin(&ctx, &mark) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&ctx, 2u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeUint(&ctx, 1u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeUint(&ctx, 2u) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborWrapEnd(&ctx, mark) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == sizeof(expect));
    CHECK(memcmp(buf, expect, sizeof(expect)) == 0);
    return 0;
}

/* A 300 byte inner item needs the 2 byte length form (59 01 2C) and the
 * wrapped item must round trip through wolfFDO_CborOpenBstr. */
static int test_wrap_long_roundtrip(void)
{
    uint8_t buf[400];
    uint8_t payload[297];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX inner;
    size_t mark = 0u;
    const uint8_t* data = NULL;
    size_t dataLen = 0u;
    size_t i;

    for (i = 0u; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)i;
    }
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&ctx, 2u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeUint(&ctx, 7u) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborWrapBegin(&ctx, &mark) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, payload, sizeof(payload)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborWrapEnd(&ctx, mark) == WOLFFDO_SUCCESS);
    /* 82 07 | 59 01 2C | 59 01 29 <297> */
    CHECK(ctx.idx == 2u + 3u + 3u + sizeof(payload));
    CHECK(buf[2] == 0x59u && buf[3] == 0x01u && buf[4] == 0x2Cu);

    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborExpectArray(&ctx, 2u) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborOpenBstr(&ctx, &inner) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecodeBstr(&inner, &data, &dataLen) == WOLFCOSE_SUCCESS);
    CHECK(dataLen == sizeof(payload));
    CHECK(memcmp(data, payload, dataLen) == 0);
    CHECK(inner.idx == inner.bufSz);
    CHECK(ctx.idx == ctx.bufSz);
    return 0;
}

static int test_wrap_no_room(void)
{
    uint8_t buf[4];
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;

    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborWrapBegin(&ctx, &mark) == WOLFFDO_E_BUFFER_SMALL);
    return 0;
}

static int test_simple_values(void)
{
    static const uint8_t in[] = { 0xF5, 0xF4, 0xF6, 0x01 };
    WOLFCOSE_CBOR_CTX ctx;
    int v = -1;

    CHECK(wc_CBOR_DecoderInit(&ctx, in, sizeof(in)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &v) == WOLFFDO_SUCCESS && v == 1);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &v) == WOLFFDO_SUCCESS && v == 0);
    CHECK(wolfFDO_CborIsNull(&ctx) == 1);
    CHECK(wolfFDO_CborDecodeNull(&ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CborIsNull(&ctx) == 0);
    CHECK(wolfFDO_CborDecodeBool(&ctx, &v) == WOLFFDO_E_CBOR);
    return 0;
}

static int test_fixed_bstr(void)
{
    static const uint8_t in[] = { 0x50, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    WOLFCOSE_CBOR_CTX ctx;
    uint8_t guid[WOLFFDO_GUID_SZ];

    CHECK(wc_CBOR_DecoderInit(&ctx, in, sizeof(in)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, guid, 15u) == WOLFFDO_E_CBOR);
    CHECK(wc_CBOR_DecoderInit(&ctx, in, sizeof(in)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_CborDecodeFixedBstr(&ctx, guid, sizeof(guid)) == WOLFFDO_SUCCESS);
    CHECK(guid[15] == 15u);
    return 0;
}

int test_cbor(void)
{
    int failures = 0;

    printf("--- CBOR helpers ---\n");
    RUN(test_wrap_short);
    RUN(test_wrap_long_roundtrip);
    RUN(test_wrap_no_room);
    RUN(test_simple_values);
    RUN(test_fixed_bstr);
    return failures;
}
