/* test_eat.c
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
#include <wolfssl/wolfcrypt/ecc.h>
#include <wolfssl/wolfcrypt/random.h>

static const uint8_t testNonce[WOLFFDO_NONCE_SZ] = {
    0x1d, 0x3f, 0xa4, 0x96, 0x4f, 0x46, 0x1b, 0xcc,
    0x03, 0x5f, 0xbb, 0xf2, 0x55, 0x90, 0xfe, 0x28
};
static const uint8_t testGuid[WOLFFDO_GUID_SZ] = {
    0xc6, 0x34, 0x48, 0x76, 0xeb, 0x0e, 0x27, 0x85,
    0x80, 0xcc, 0x8b, 0xc1, 0x1f, 0xae, 0x47, 0x69
};

/* The claims map go-fdo sent in TO1.ProveToRV (captured transcript):
 * a2 0a 50 <nonce> 19 0100 51 01 <guid> */
static int test_eat_claims_match_gofdo(void)
{
    static const uint8_t expect[] = {
        0xa2, 0x0a, 0x50,
        0x1d, 0x3f, 0xa4, 0x96, 0x4f, 0x46, 0x1b, 0xcc,
        0x03, 0x5f, 0xbb, 0xf2, 0x55, 0x90, 0xfe, 0x28,
        0x19, 0x01, 0x00, 0x51, 0x01,
        0xc6, 0x34, 0x48, 0x76, 0xeb, 0x0e, 0x27, 0x85,
        0x80, 0xcc, 0x8b, 0xc1, 0x1f, 0xae, 0x47, 0x69
    };
    uint8_t buf[64];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_EAT_CLAIMS claims;

    memset(&claims, 0, sizeof(claims));
    claims.nonce = testNonce;
    claims.guid = testGuid;
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_EatEncodeClaims(&ctx, &claims) == WOLFFDO_SUCCESS);
    CHECK(ctx.idx == sizeof(expect));
    CHECK(memcmp(buf, expect, sizeof(expect)) == 0);
    return 0;
}

static int test_eat_claims_with_fdo_payload(void)
{
    static const uint8_t payload[] = { 0x82, 0x01, 0x02 };
    uint8_t buf[64];
    WOLFCOSE_CBOR_CTX ctx;
    WOLFFDO_EAT_CLAIMS claims;
    size_t count = 0u;
    int64_t label = 0;
    const uint8_t* raw = NULL;
    size_t rawLen = 0u;

    claims.nonce = testNonce;
    claims.guid = testGuid;
    claims.fdoPayload = payload;
    claims.fdoPayloadLen = sizeof(payload);
    CHECK(wc_CBOR_EncoderInit(&ctx, buf, sizeof(buf)) == WOLFCOSE_SUCCESS);
    CHECK(wolfFDO_EatEncodeClaims(&ctx, &claims) == WOLFFDO_SUCCESS);
    CHECK(wc_CBOR_DecoderInit(&ctx, buf, ctx.idx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeMapStart(&ctx, &count) == WOLFCOSE_SUCCESS && count == 3u);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS && wc_CBOR_Skip(&ctx) == WOLFCOSE_SUCCESS);
    CHECK(wc_CBOR_DecodeInt(&ctx, &label) == WOLFCOSE_SUCCESS && label == WOLFFDO_EAT_FDO);
    CHECK(wc_CBOR_SkipItem(&ctx, &raw, &rawLen) == WOLFCOSE_SUCCESS);
    CHECK(rawLen == sizeof(payload) && memcmp(raw, payload, rawLen) == 0);
    CHECK(ctx.idx == ctx.bufSz);
    return 0;
}

typedef struct {
    ecc_key* key;
    WC_RNG*  rng;
    int      calls;
} EXT_SIGN_CTX;

/* Stand-in for a TPM: signs the digest with the raw r||s output format. */
static int ext_sign_cb(void* cbCtx, int32_t alg, const uint8_t* tbs,
                       size_t tbsSz, uint8_t* sig, size_t sigSz, size_t* sigLen)
{
    EXT_SIGN_CTX* c = (EXT_SIGN_CTX*)cbCtx;
    mp_int r;
    mp_int s;
    int ret;

    (void)alg;
    if (sigSz < 64u) {
        return -1;
    }
    c->calls++;
    ret = mp_init_multi(&r, &s, NULL, NULL, NULL, NULL);
    if (ret == 0) {
        ret = wc_ecc_sign_hash_ex(tbs, (word32)tbsSz, c->rng, c->key, &r, &s);
    }
    if (ret == 0) {
        ret = mp_to_unsigned_bin_len(&r, sig, 32);
    }
    if (ret == 0) {
        ret = mp_to_unsigned_bin_len(&s, sig + 32, 32);
    }
    mp_clear(&r);
    mp_clear(&s);
    *sigLen = 64u;
    return ret;
}

static int sign_and_verify(int useExt)
{
    WC_RNG rng;
    ecc_key ecc;
    WOLFCOSE_KEY key;
    WOLFCOSE_HDR hdr;
    WOLFFDO_EAT_CLAIMS claims;
    EXT_SIGN_CTX ext;
    uint8_t payload[64];
    uint8_t scratch[WOLFCOSE_MAX_SCRATCH_SZ];
    uint8_t token[256];
    size_t tokenLen = 0u;
    const uint8_t* vp = NULL;
    size_t vpLen = 0u;
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
    int ret;

    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_DEVICE, aad, sizeof(aad),
                                  &aadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_ecc_init(&ecc) == 0);
    CHECK(wc_ecc_make_key(&rng, 32, &ecc) == 0);
    CHECK(wc_CoseKey_Init(&key) == WOLFCOSE_SUCCESS);
    CHECK(wc_CoseKey_SetEcc(&key, WOLFCOSE_CRV_P256, &ecc) == WOLFCOSE_SUCCESS);
    if (useExt) {
        ext.key = &ecc;
        ext.rng = &rng;
        ext.calls = 0;
        CHECK(wc_CoseKey_SetExtSigner(&key, ext_sign_cb, &ext) == WOLFCOSE_SUCCESS);
    }
    memset(&claims, 0, sizeof(claims));
    claims.nonce = testNonce;
    claims.guid = testGuid;
    ret = wolfFDO_EatSign(&key, WOLFCOSE_ALG_ES256, &claims, aad, aadLen,
                          payload, sizeof(payload), scratch, sizeof(scratch),
                          token, sizeof(token), &tokenLen, &rng);
    CHECK(ret == WOLFFDO_SUCCESS);
    /* tag 18, array of 4, protected header bstr a10126 (alg ES256) */
    CHECK(token[0] == 0xD2u && token[1] == 0x84u);
    CHECK(token[2] == 0x43u && token[3] == 0xA1u && token[4] == 0x01u && token[5] == 0x26u);
    if (useExt) {
        CHECK(ext.calls == 1);
    }

    /* verify with the public half through wolfCOSE, no external signer */
    CHECK(wc_CoseKey_Init(&key) == WOLFCOSE_SUCCESS);
    CHECK(wc_CoseKey_SetEcc(&key, WOLFCOSE_CRV_P256, &ecc) == WOLFCOSE_SUCCESS);
    ret = wc_CoseSign1_Verify(&key, token, tokenLen, NULL, 0u, aad, aadLen,
                              scratch, sizeof(scratch), &hdr, &vp, &vpLen);
    CHECK(ret == WOLFCOSE_SUCCESS);
    CHECK(vpLen == 40u && vp[0] == 0xA2u);

    /* the domain tag is part of the signature */
    ret = wc_CoseSign1_Verify(&key, token, tokenLen, NULL, 0u, NULL, 0u,
                              scratch, sizeof(scratch), &hdr, &vp, &vpLen);
    CHECK(ret != WOLFCOSE_SUCCESS);

    /* a flipped payload byte must fail */
    token[12] ^= 0x01u;
    ret = wc_CoseSign1_Verify(&key, token, tokenLen, NULL, 0u, aad, aadLen,
                              scratch, sizeof(scratch), &hdr, &vp, &vpLen);
    CHECK(ret != WOLFCOSE_SUCCESS);

    wc_CoseKey_Free(&key);
    wc_ecc_free(&ecc);
    wc_FreeRng(&rng);
    return 0;
}

static int test_eat_sign_sw(void)
{
    return sign_and_verify(0);
}

static int test_eat_sign_ext(void)
{
    return sign_and_verify(1);
}

#if defined(WOLFFDO_HAVE_MLDSA) && defined(WOLFCOSE_HAVE_MLDSA)
/* ML-DSA-65 attestation token: the post-quantum device signature, verified
 * with the domain tag like the ECDSA one. */
static int test_eat_sign_mldsa65(void)
{
    static uint8_t token[4096];
    static uint8_t scratch[WOLFCOSE_MAX_SCRATCH_SZ];
    WC_RNG rng;
    wc_MlDsaKey mldsa;
    WOLFCOSE_KEY key;
    WOLFCOSE_HDR hdr;
    WOLFFDO_EAT_CLAIMS claims;
    uint8_t payload[64];
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
    size_t tokenLen = 0u;
    const uint8_t* vp = NULL;
    size_t vpLen = 0u;

    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_DEVICE, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_MlDsaKey_Init(&mldsa, NULL, INVALID_DEVID) == 0);
    CHECK(wc_MlDsaKey_SetParams(&mldsa, WC_ML_DSA_65) == 0);
    CHECK(wc_MlDsaKey_MakeKey(&mldsa, &rng) == 0);
    CHECK(wc_CoseKey_Init(&key) == WOLFCOSE_SUCCESS);
    CHECK(wc_CoseKey_SetMlDsa(&key, WOLFCOSE_ALG_ML_DSA_65, &mldsa) == WOLFCOSE_SUCCESS);
    memset(&claims, 0, sizeof(claims));
    claims.nonce = testNonce;
    claims.guid = testGuid;
    CHECK(wolfFDO_EatSign(&key, WOLFCOSE_ALG_ML_DSA_65, &claims, aad, aadLen,
                          payload, sizeof(payload), scratch, sizeof(scratch),
                          token, sizeof(token), &tokenLen, &rng) == WOLFFDO_SUCCESS);
    /* 3309-byte signature plus the token framing */
    CHECK(tokenLen > 3309u && tokenLen < 3400u);
    CHECK(wc_CoseSign1_Verify(&key, token, tokenLen, NULL, 0u, aad, aadLen,
                              scratch, sizeof(scratch), &hdr, &vp, &vpLen) == WOLFCOSE_SUCCESS);
    CHECK(hdr.alg == WOLFCOSE_ALG_ML_DSA_65 && vpLen == 40u);
    token[tokenLen - 1u] ^= 0x01u;
    CHECK(wc_CoseSign1_Verify(&key, token, tokenLen, NULL, 0u, aad, aadLen,
                              scratch, sizeof(scratch), &hdr, &vp, &vpLen) != WOLFCOSE_SUCCESS);
    wc_CoseKey_Free(&key);
    wc_MlDsaKey_Free(&mldsa);
    wc_FreeRng(&rng);
    return 0;
}

#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
/* HashML-DSA-65 under the private identifier: a software pre-hash signer
 * stands in for the TPM, and the token is checked the way an Owner would,
 * from the Sig_structure with wc_MlDsaKey_VerifyCtxHash. The SHA-256
 * pre-hash is below the FIPS 204 strength for this level, so wolfCrypt
 * must be built to allow it. */
typedef struct {
    wc_MlDsaKey* key;
    WC_RNG* rng;
} HMLDSA_SIGNER;

static int hmldsa_sign(void* ctx, int32_t alg, const uint8_t* tbs,
                       size_t tbsSz, uint8_t* sig, size_t sigSz,
                       size_t* sigLen)
{
    HMLDSA_SIGNER* s = (HMLDSA_SIGNER*)ctx;
    word32 len = (word32)sigSz;

    if ((alg != WOLFFDO_SG_HMLDSA65) || (tbsSz != 32u)) {
        return -1;
    }
    if (wc_MlDsaKey_SignCtxHash(s->key, NULL, 0, sig, &len, tbs,
                                (word32)tbsSz, WC_HASH_TYPE_SHA256,
                                s->rng) != 0) {
        return -1;
    }
    *sigLen = len;
    return 0;
}

static int hmldsa_verify(wc_MlDsaKey* mldsa, const uint8_t* token,
                         size_t tokenLen, const uint8_t* aad, size_t aadLen,
                         uint8_t* scratch, size_t scratchSz)
{
    WOLFCOSE_CBOR_CTX ctx;
    const uint8_t* prot = NULL;
    const uint8_t* payload = NULL;
    const uint8_t* sig = NULL;
    size_t protLen = 0u, payloadLen = 0u, sigLen = 0u, structLen = 0u;
    uint64_t tag = 0u;
    uint8_t digest[32];
    int res = 0;

    if ((wc_CBOR_DecoderInit(&ctx, token, tokenLen) != WOLFCOSE_SUCCESS) ||
        (wc_CBOR_DecodeTag(&ctx, &tag) != WOLFCOSE_SUCCESS) || (tag != 18u) ||
        (wolfFDO_CborExpectArray(&ctx, 4u) != WOLFFDO_SUCCESS) ||
        (wc_CBOR_DecodeBstr(&ctx, &prot, &protLen) != WOLFCOSE_SUCCESS) ||
        (wc_CBOR_Skip(&ctx) != WOLFCOSE_SUCCESS) ||
        (wc_CBOR_DecodeBstr(&ctx, &payload, &payloadLen) != WOLFCOSE_SUCCESS) ||
        (wc_CBOR_DecodeBstr(&ctx, &sig, &sigLen) != WOLFCOSE_SUCCESS)) {
        return 0;
    }
    if ((wolfFDO_SigStructure(prot, protLen, aad, aadLen, payload, payloadLen,
                              scratch, scratchSz, &structLen) != 0) ||
        (wc_Sha256Hash(scratch, (word32)structLen, digest) != 0) ||
        (wc_MlDsaKey_VerifyCtxHash(mldsa, sig, (word32)sigLen, NULL, 0, digest,
                                   sizeof(digest), WC_HASH_TYPE_SHA256,
                                   &res) != 0)) {
        return 0;
    }
    return res;
}

static int test_eat_sign_hmldsa65(void)
{
    static uint8_t token[4096];
    static uint8_t scratch[WOLFCOSE_MAX_SCRATCH_SZ];
    WC_RNG rng;
    wc_MlDsaKey mldsa;
    WOLFCOSE_KEY key;
    HMLDSA_SIGNER signer;
    WOLFFDO_KEY_CB cb;
    WOLFFDO_EAT_CLAIMS claims;
    uint8_t payload[64];
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    size_t aadLen = 0u;
    size_t tokenLen = 0u;

    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_DEVICE, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    CHECK(wc_InitRng(&rng) == 0);
    CHECK(wc_MlDsaKey_Init(&mldsa, NULL, INVALID_DEVID) == 0);
    CHECK(wc_MlDsaKey_SetParams(&mldsa, WC_ML_DSA_65) == 0);
    CHECK(wc_MlDsaKey_MakeKey(&mldsa, &rng) == 0);
    signer.key = &mldsa;
    signer.rng = &rng;
    memset(&cb, 0, sizeof(cb));
    cb.sign = hmldsa_sign;
    CHECK(wolfFDO_DevKeyInit(&key, WOLFFDO_SG_HMLDSA65, &cb, &signer) == WOLFFDO_SUCCESS);
    memset(&claims, 0, sizeof(claims));
    claims.nonce = testNonce;
    claims.guid = testGuid;
    CHECK(wolfFDO_EatSign(&key, WOLFFDO_SG_HMLDSA65, &claims, aad, aadLen,
                          payload, sizeof(payload), scratch, sizeof(scratch),
                          token, sizeof(token), &tokenLen, &rng) == WOLFFDO_SUCCESS);
    CHECK(tokenLen > 3309u && tokenLen < 3400u);
    CHECK(hmldsa_verify(&mldsa, token, tokenLen, aad, aadLen, scratch, sizeof(scratch)) == 1);
    /* a different domain tag, then a damaged signature byte */
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_TO_RV, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    CHECK(hmldsa_verify(&mldsa, token, tokenLen, aad, aadLen, scratch, sizeof(scratch)) == 0);
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_PROVE_DEVICE, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    token[tokenLen - 1u] ^= 0x01u;
    CHECK(hmldsa_verify(&mldsa, token, tokenLen, aad, aadLen, scratch, sizeof(scratch)) == 0);
    wc_CoseKey_Free(&key);
    wc_MlDsaKey_Free(&mldsa);
    wc_FreeRng(&rng);
    return 0;
}
#endif /* WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH */
#endif

/* the streamed digest equals the digest of the encoded Sig_structure for
 * every byte string header length, with and without a domain tag */
static int test_sigstruct_hash(void)
{
    static uint8_t payload[65536];
    static uint8_t encoded[65536 + 128];
    static const size_t lens[7] = { 0u, 23u, 24u, 255u, 256u, 65535u,
                                    65536u };
    static const uint8_t prot[3] = { 0xA1, 0x01, 0x26 };
    uint8_t aad[WOLFFDO_MAX_AAD_SZ];
    uint8_t digest[64];
    WOLFFDO_HASH h;
    size_t aadLen = 0u;
    size_t encLen = 0u;
    size_t digestLen = 0u;
    size_t i;
    int withAad;
    int32_t types[2] = { WOLFFDO_HASH_SHA256, WOLFFDO_HASH_SHA384 };
#ifndef WOLFFDO_NO_SHA384
    int typeCount = 2;
#else
    int typeCount = 1;
#endif
    int ti;

    for (i = 0u; i < sizeof(payload); i++) {
        payload[i] = (uint8_t)(i * 7u);
    }
    CHECK(wolfFDO_DomainAadEncode(WOLFFDO_AAD_OVENTRY, aad, sizeof(aad), &aadLen) == WOLFFDO_SUCCESS);
    for (ti = 0; ti < typeCount; ti++) {
        for (withAad = 0; withAad < 2; withAad++) {
            for (i = 0u; i < 7u; i++) {
                const uint8_t* a = withAad ? aad : NULL;
                size_t aLen = withAad ? aadLen : 0u;
                CHECK(wolfFDO_SigStructure(prot, sizeof(prot), a, aLen, payload, lens[i], encoded, sizeof(encoded), &encLen) == WOLFFDO_SUCCESS);
                CHECK(wolfFDO_Hash(types[ti], encoded, encLen, &h) == WOLFFDO_SUCCESS);
                CHECK(wolfFDO_SigStructureHash(types[ti], prot, sizeof(prot), a, aLen, payload, lens[i], digest, sizeof(digest), &digestLen) == WOLFFDO_SUCCESS);
                CHECK(digestLen == h.len && memcmp(digest, h.val, h.len) == 0);
            }
        }
    }
    CHECK(wolfFDO_SigStructureHash(types[typeCount - 1], prot, sizeof(prot), NULL, 0u, payload, 1u, digest, 16u, &digestLen) == WOLFFDO_E_BUFFER_SMALL);
    return 0;
}

int test_eat(void)
{
    int failures = 0;

    printf("--- EAT ---\n");
    RUN(test_sigstruct_hash);
    RUN(test_eat_claims_match_gofdo);
    RUN(test_eat_claims_with_fdo_payload);
    RUN(test_eat_sign_sw);
    RUN(test_eat_sign_ext);
#if defined(WOLFFDO_HAVE_MLDSA) && defined(WOLFCOSE_HAVE_MLDSA)
    RUN(test_eat_sign_mldsa65);
#ifdef WOLFSSL_MLDSA_ALLOW_WEAK_PREHASH
    RUN(test_eat_sign_hmldsa65);
#endif
#endif
    return failures;
}
