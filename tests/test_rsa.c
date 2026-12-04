/* test_rsa.c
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
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/asn_public.h>

#ifndef NO_RSA

/* Build a tagged COSE_Sign1 over payload with an RSA key: RS256 (PKCS#1
 * v1.5) or PS256, the way an Owner would, then verify it. */
static int sign_and_verify(int pss)
{
    static const uint8_t payload[] = { 0x83, 0x01, 0x02, 0x03 };
    static const uint8_t prot256[] = { 0xA1, 0x01, 0x39, 0x01, 0x00 }; /* {1: -257} */
    static const uint8_t protPs[] = { 0xA1, 0x01, 0x38, 0x24 };        /* {1: -37} */
    WC_RNG rng;
    RsaKey key;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_HASH digest;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t sigStruct[128];
    uint8_t sig[256];
    uint8_t encSig[128];
    uint8_t msg[400];
    uint8_t scratch[2048];
    size_t aadLen = 0u;
    size_t msgLen;
    int32_t alg = 0;
    int sigLen;
    word32 encLen;
    const uint8_t* prot = pss ? protPs : prot256;
    size_t protLen = pss ? sizeof(protPs) : sizeof(prot256);

    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_InitRsaKey(&key, NULL) == 0);
    CHECK(wc_RsaSetRNG(&key, &rng) == 0);
    CHECK(wc_MakeRsaKey(&key, 2048, 65537, &rng) == 0);
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_OVENTRY, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);

    /* Sig_structure = ["Signature1", protected, external_aad, payload] */
    CHECK(wc_CBOR_EncoderInit(&ctx, sigStruct, sizeof(sigStruct)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&ctx, 4u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)"Signature1", 10u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, prot, protLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, aad, aadLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, payload, sizeof(payload)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA256, sigStruct, ctx.idx, &digest) == WOLFFDO_SUCCESS);
    if (pss) {
        sigLen = wc_RsaPSS_Sign(digest.val, (word32)digest.len, sig, sizeof(sig),
                                WC_HASH_TYPE_SHA256, WC_MGF1SHA256, &key, &rng);
    }
    else {
        encLen = wc_EncodeSignature(encSig, digest.val, (word32)digest.len,
                                    wc_HashGetOID(WC_HASH_TYPE_SHA256));
        CHECK(encLen > 0u);
        sigLen = wc_RsaSSL_Sign(encSig, encLen, sig, sizeof(sig), &key, &rng);
    }
    CHECK(sigLen == 256);

    /* 18([protected, {}, payload, signature]) */
    CHECK(wc_CBOR_EncoderInit(&ctx, msg, sizeof(msg)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeTag(&ctx, 18u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeArrayStart(&ctx, 4u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, prot, protLen) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeMapStart(&ctx, 0u) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, payload, sizeof(payload)) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_EncodeBstr(&ctx, sig, (size_t)sigLen) == WOLFCOSE_SUCCESS);
    msgLen = ctx.idx;

    CHECK(wolfFDO_Sign1VerifyRsa(&key, msg, msgLen, aad, aadLen, scratch, sizeof(scratch), &alg) == WOLFFDO_SUCCESS);
    CHECK(alg == (pss ? WOLFFDO_SG_PS256 : WOLFFDO_SG_RS256));
    /* the scratch holds the signature copy and the DigestInfo, no more */
    CHECK(wolfFDO_Sign1VerifyRsa(&key, msg, msgLen, aad, aadLen, scratch, 256u + 128u, &alg) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Sign1VerifyRsa(&key, msg, msgLen, aad, aadLen, scratch, 256u + 127u, &alg) == WOLFFDO_E_BUFFER_SMALL);
    /* wrong domain tag, then a damaged payload byte */
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_OVHDR, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Sign1VerifyRsa(&key, msg, msgLen, aad, aadLen, scratch, sizeof(scratch), &alg) == WOLFFDO_E_CRYPTO);
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_OVENTRY, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    msg[protLen + 6] ^= 0x01u;
    CHECK(wolfFDO_Sign1VerifyRsa(&key, msg, msgLen, aad, aadLen, scratch, sizeof(scratch), &alg) == WOLFFDO_E_CRYPTO);

    wc_FreeRsaKey(&key);
    wc_FreeRng(&rng);
    return 0;
}

static int test_rsa_rs256(void)
{
    return sign_and_verify(0);
}

static int test_rsa_ps256(void)
{
    return sign_and_verify(1);
}
#endif

int test_rsa(void)
{
    int failures = 0;

    printf("--- RSA Owner signatures ---\n");
#ifndef NO_RSA
    RUN(test_rsa_rs256);
    RUN(test_rsa_ps256);
#endif
    return failures;
}
