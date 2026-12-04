/* test_di.c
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
#include "di_vectors.h"

/* OVHeader from the go-fdo DI.SetCredentials transcript */
static int test_ovheader_decode(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_OVHEADER hdr;
    WOLFFDO_RVINFO rv;

    CHECK(wc_CBOR_DecoderInit(&ctx, diOvHeader, sizeof(diOvHeader)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_OvHeaderDecode(&ctx, &hdr) == WOLFFDO_SUCCESS);
    CHECK(hdr.protVer == 200u);
    CHECK(hdr.guid[0] == 0xC6u && hdr.guid[15] == 0x69u);
    CHECK(hdr.deviceInfoLen == 6u && memcmp(hdr.deviceInfo, "gotest", 6u) == 0);
    CHECK(hdr.pubKey.pkType == WOLFFDO_PK_SECP256R1 && hdr.pubKey.pkEnc == WOLFFDO_PKENC_X509);
    CHECK(hdr.pubKey.bodyLen == 91u && hdr.pubKey.body[0] == 0x30u);
    CHECK(hdr.pubKeyRaw[0] == 0x83u && hdr.pubKeyRawLen == 3u + 2u + 91u);
    CHECK(hdr.haveCertChainHash && hdr.certChainHash.type == WOLFFDO_HASH_SHA256);
    CHECK(ctx.idx == ctx.bufSz);

    /* the raw RendezvousInfo decodes: two directives */
    CHECK(wc_CBOR_DecoderInit(&ctx, hdr.rvInfo, hdr.rvInfoLen) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_RvInfoDecode(&ctx, &rv) == WOLFFDO_SUCCESS);
    CHECK(rv.count == 2u);
    CHECK(rv.dir[0].count == 1u && rv.dir[0].instr[0].var == WOLFFDO_RV_DELAYSEC);
    CHECK(rv.dir[1].count == 3u && rv.dir[1].instr[0].var == WOLFFDO_RV_PROTOCOL);
    CHECK(rv.dir[1].instr[1].var == WOLFFDO_RV_IPADDRESS && rv.dir[1].instr[2].var == WOLFFDO_RV_DEVPORT);
    return 0;
}

/* MfgInfo as sent by the go-fdo client: [pkType, pkEnc, serial, model, CSR] */
static int test_mfginfo_shape(void)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t count = 0u;
    uint64_t v = 0u;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    CHECK(wc_CBOR_DecoderInit(&ctx, diMfgInfo, sizeof(diMfgInfo)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeArrayStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 5u);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == WOLFFDO_PK_SECP256R1);
    CHECK(wc_CBOR_DecodeUint(&ctx, &v) == WOLFCOSE_SUCCESS && v == WOLFFDO_PKENC_X509);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeTstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && sLen == 6u);
    CHECK(wc_CBOR_DecodeBstr(&ctx, &s, &sLen) == WOLFCOSE_SUCCESS && s[0] == 0x30u);
    CHECK(ctx.idx == ctx.bufSz);
    return 0;
}

int test_di(void)
{
    int failures = 0;

    printf("--- Device Initialize ---\n");
    RUN(test_ovheader_decode);
    RUN(test_mfginfo_shape);
    return failures;
}
