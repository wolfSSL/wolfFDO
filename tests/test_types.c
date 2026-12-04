/* test_types.c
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

/* Hash = [-16, h'00..1F'] encodes as 82 2F 58 20 <32 bytes> */
static int test_hash(void)
{
    uint8_t buf[64];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH h;
    WOLFFDO_HASH d;
    size_t i;

    memset(&h, 0, sizeof(h));
    h.type = WOLFFDO_HASH_SHA256;
    h.len = 32u;
    for (i = 0u; i < 32u; i++) {
        h.val[i] = (uint8_t)i;
    }
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_HashEncode(&ctx, &h) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == 36u);
    CHECK(buf[0] == 0x82u && buf[1] == 0x2Fu && buf[2] == 0x58u && buf[3] == 0x20u);

    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_HashDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.type == WOLFFDO_HASH_SHA256 && d.len == 32u);
    CHECK(memcmp(d.val, h.val, 32u) == 0);

    /* length must match the type */
    h.len = 31u;
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_HashEncode(&ctx, &h) == WOLFFDO_E_INVALID_ARG);
#ifndef WOLFFDO_NO_SHA384
    h.len = 48u;
    h.type = WOLFFDO_HMAC_SHA384;
    CHECK(wolfFDO_HashEncode(&ctx, &h) == WOLFFDO_SUCCESS);
    CHECK(buf[1] == 0x06u && buf[3] == 0x30u);
#endif

    /* [SHA-256, 20 bytes] and an unknown type are rejected on decode */
    buf[0] = 0x82u;
    buf[1] = 0x2Fu;
    buf[2] = 0x54u;
    CHECK(wc_CBOR_DecoderInit(&ctx, buf, 23u) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_HashDecode(&ctx, &d) == WOLFFDO_E_UNSUPPORTED);
    buf[1] = 0x18u;
    buf[2] = 0x63u;
    buf[3] = 0x58u;
    buf[4] = 0x20u;
    CHECK(wc_CBOR_DecoderInit(&ctx, buf, 37u) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_HashDecode(&ctx, &d) == WOLFFDO_E_UNSUPPORTED);
    return 0;
}

/* PublicKey = [10, 1, h'3059...'] (SECP256R1, X509) */
static int test_pubkey(void)
{
    static const uint8_t der[] = { 0x30, 0x59, 0x30, 0x13 };
    uint8_t buf[32];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_PUBKEY pk;
    WOLFFDO_PUBKEY d;
    static const uint8_t expect[] = { 0x83, 0x0A, 0x01, 0x44, 0x30, 0x59, 0x30, 0x13 };

    pk.pkType = WOLFFDO_PK_SECP256R1;
    pk.pkEnc = WOLFFDO_PKENC_X509;
    pk.body = der;
    pk.bodyLen = sizeof(der);
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_PubKeyEncode(&ctx, &pk) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == sizeof(expect));
    CHECK(memcmp(buf, expect, sizeof(expect)) == 0);

    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_PubKeyDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.pkType == WOLFFDO_PK_SECP256R1 && d.pkEnc == WOLFFDO_PKENC_X509);
    CHECK(d.bodyLen == sizeof(der) && memcmp(d.body, der, sizeof(der)) == 0);
    CHECK(d.body == buf + 4);
    return 0;
}

/* SigInfo = [-7, h''] encodes as 82 26 40 */
static int test_siginfo(void)
{
    uint8_t buf[8];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_SIGINFO si;
    WOLFFDO_SIGINFO d;
    static const uint8_t expect[] = { 0x82, 0x26, 0x40 };

    si.sgType = WOLFFDO_SG_ES256;
    si.info = NULL;
    si.infoLen = 0u;
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_SigInfoEncode(&ctx, &si) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == sizeof(expect) && memcmp(buf, expect, sizeof(expect)) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_SigInfoDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.sgType == WOLFFDO_SG_ES256 && d.infoLen == 0u);
    return 0;
}

/* RendezvousInfo with one directive: [[5, bstr .cbor "rv.example"],
 * [3, bstr .cbor 8080], [12, bstr .cbor 1]] */
static int test_rvinfo(void)
{
    uint8_t dns[16];
    uint8_t port[4];
    uint8_t prot[2];
    uint8_t buf[64];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_RVINFO rv;
    WOLFFDO_RVINFO d;
    uint64_t v = 0u;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    CHECK(wc_CBOR_EncoderInit(&ctx, dns, sizeof(dns)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)"rv.example", 10u) == WOLFCOSE_SUCCESS);
    rv.count = 1u;
    rv.dir[0].count = 3u;
    rv.dir[0].instr[0].var = WOLFFDO_RV_DNS;
    rv.dir[0].instr[0].val = dns;
    rv.dir[0].instr[0].valLen = ctx.idx;
    CHECK(wc_CBOR_EncoderInit(&ctx, port, sizeof(port)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeUint(&ctx, 8080u) == WOLFCOSE_SUCCESS);
    rv.dir[0].instr[1].var = WOLFFDO_RV_DEVPORT;
    rv.dir[0].instr[1].val = port;
    rv.dir[0].instr[1].valLen = ctx.idx;
    CHECK(wc_CBOR_EncoderInit(&ctx, prot, sizeof(prot)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeUint(&ctx, WOLFFDO_RVPROT_HTTP) == WOLFCOSE_SUCCESS);
    rv.dir[0].instr[2].var = WOLFFDO_RV_PROTOCOL;
    rv.dir[0].instr[2].val = prot;
    rv.dir[0].instr[2].valLen = ctx.idx;

    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_RvInfoEncode(&ctx, &rv) == WOLFFDO_SUCCESS);
    /* 81 83 82 05 4B <11> 82 03 43 <3> 82 0C 41 <1> */
    CHECK(ctx.idx == 2u + 3u + 11u + 3u + 3u + 3u + 1u);
    CHECK(buf[0] == 0x81u && buf[1] == 0x83u && buf[2] == 0x82u && buf[3] == 0x05u && buf[4] == 0x4Bu);

    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_RvInfoDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.count == 1u && d.dir[0].count == 3u);
    CHECK(d.dir[0].instr[0].var == WOLFFDO_RV_DNS);
    CHECK(wc_CBOR_DecoderInit(&ctx, d.dir[0].instr[0].val, d.dir[0].instr[0].valLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS);
    CHECK(sLen == 10u && memcmp(s, "rv.example", 10u) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, d.dir[0].instr[1].val, d.dir[0].instr[1].valLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == 8080u);
    CHECK(d.dir[0].instr[2].var == WOLFFDO_RV_PROTOCOL);
    return 0;
}

static int test_rvinfo_limits(void)
{
    /* 5 directives exceeds WOLFFDO_MAX_RVDIRECTIVES (4) */
    static const uint8_t in[] = { 0x85, 0x80, 0x80, 0x80, 0x80, 0x80 };
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_RVINFO d;

    CHECK(wc_CBOR_DecoderInit(&ctx, in, sizeof(in)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_RvInfoDecode(&ctx, &d) == WOLFFDO_E_LIMIT);
    return 0;
}

/* ErrorMessage = [100, 80, "bad", null, 1] encodes as
 * 85 18 64 18 50 63 62 61 64 F6 01 */
static int test_errmsg(void)
{
    uint8_t buf[32];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_ERRMSG em;
    WOLFFDO_ERRMSG d;
    static const uint8_t expect[] = { 0x85, 0x18, 0x64, 0x18, 0x50, 0x63, 0x62, 0x61, 0x64, 0xF6, 0x01 };
    static const uint8_t tagged[] = { 0x85, 0x18, 0x64, 0x18, 0x50, 0x63, 0x62, 0x61, 0x64,
                                      0xC1, 0x1A, 0x69, 0x00, 0x00, 0x00, 0x02 };

    memset(&em, 0, sizeof(em));
    em.code = 100u;
    em.prevMsg = 80u;
    em.str = "bad";
    em.strLen = 3u;
    em.cid = 1u;
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_ErrMsgEncode(&ctx, &em) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == sizeof(expect) && memcmp(buf, expect, sizeof(expect)) == 0);
    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_ErrMsgDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.code == 100u && d.prevMsg == 80u && d.strLen == 3u && d.ts == 0u && d.cid == 1u);
    CHECK(memcmp(d.str, "bad", 3u) == 0);

    CHECK(wc_CBOR_DecoderInit(&ctx, tagged, sizeof(tagged)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_ErrMsgDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.ts == 0x69000000u && d.cid == 2u);

    em.ts = 0x69000000u;
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_ErrMsgEncode(&ctx, &em) == WOLFFDO_SUCCESS);
    CHECK(buf[9] == 0xC1u && buf[10] == 0x1Au);
    return 0;
}

/* ErrorMessage as sent by the go-fdo server for an unsupported message
 * type: [500, 80, "unsupported message type", 1792323060, null]. The
 * timestamp is a bare uint and the correlation id is null. */
static int test_errmsg_gofdo(void)
{
    static const uint8_t in[] = {
        0x85, 0x19, 0x01, 0xF4, 0x18, 0x50, 0x78, 0x18, 0x75, 0x6E, 0x73,
        0x75, 0x70, 0x70, 0x6F, 0x72, 0x74, 0x65, 0x64, 0x20, 0x6D, 0x65,
        0x73, 0x73, 0x61, 0x67, 0x65, 0x20, 0x74, 0x79, 0x70, 0x65, 0x1A,
        0x6A, 0xDF, 0xED, 0xF4, 0xF6
    };
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_ERRMSG d;

    CHECK(wc_CBOR_DecoderInit(&ctx, in, sizeof(in)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_ErrMsgDecode(&ctx, &d) == WOLFFDO_SUCCESS);
    CHECK(d.code == 500u && d.prevMsg == 80u && d.strLen == 24u);
    CHECK(memcmp(d.str, "unsupported message type", 24u) == 0);
    CHECK(d.ts == 0x6ADFEDF4u && d.cid == 0u);
    CHECK(ctx.idx == ctx.bufSz);
    return 0;
}

static int test_error_strings(void)
{
#ifndef WOLFFDO_NO_ERROR_STRINGS
    CHECK(strcmp(wolfFDO_ErrorString(WOLFFDO_SUCCESS), "success") == 0);
    CHECK(strcmp(wolfFDO_ErrorString(WOLFFDO_E_VOUCHER),
                 "ownership voucher rejected") == 0);
    CHECK(strcmp(wolfFDO_ErrorString(-7), "unknown") == 0);
#else
    CHECK(strcmp(wolfFDO_ErrorString(WOLFFDO_SUCCESS), "") == 0);
#endif
    return 0;
}

int test_types(void)
{
    int failures = 0;

    printf("--- Protocol types ---\n");
    RUN(test_error_strings);
    RUN(test_hash);
    RUN(test_pubkey);
    RUN(test_siginfo);
    RUN(test_rvinfo);
    RUN(test_rvinfo_limits);
    RUN(test_errmsg);
    RUN(test_errmsg_gofdo);
    return failures;
}
