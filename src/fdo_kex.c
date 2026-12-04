/* fdo_kex.c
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
#include <wolfssl/wolfcrypt/random.h>

static int suite_params(int suite, int* coordSz, size_t* randLen, int* curveId)
{
    int ret = WOLFFDO_SUCCESS;

    if (suite == WOLFFDO_KEX_ECDH256) {
        *coordSz = 32;
        *randLen = 16u;
        *curveId = ECC_SECP256R1;
    }
    else if (suite == WOLFFDO_KEX_ECDH384) {
        *coordSz = 48;
        *randLen = 48u;
        *curveId = ECC_SECP384R1;
    }
    else {
        ret = WOLFFDO_E_UNSUPPORTED;
    }
    return ret;
}

int wolfFDO_KexEcdhInit(WOLFFDO_KEX_ECDH* kex, int suite, WC_RNG* rng)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int curveId = 0;

    if ((kex != NULL) && (rng != NULL)) {
        memset(kex, 0, sizeof(*kex));
        ret = suite_params(suite, &kex->coordSz, &kex->randLen, &curveId);
        if (ret == WOLFFDO_SUCCESS) {
            kex->suite = suite;
            if (wc_ecc_init(&kex->key) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                kex->keyInit = 1;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            if ((wc_ecc_make_key_ex(rng, kex->coordSz, &kex->key,
                                    curveId) != 0) ||
                (wc_ecc_set_rng(&kex->key, rng) != 0) ||
                (wc_RNG_GenerateBlock(rng, kex->rand,
                                      (word32)kex->randLen) != 0)) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret != WOLFFDO_SUCCESS) {
            wolfFDO_KexEcdhFree(kex);
        }
    }
    return ret;
}

static void put_blen(uint8_t* p, size_t len)
{
    p[0] = (uint8_t)(len >> 8);
    p[1] = (uint8_t)len;
}

int wolfFDO_KexEcdhGetParam(WOLFFDO_KEX_ECDH* kex, uint8_t* out, size_t outSz,
                            size_t* outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    word32 xLen;
    word32 yLen;
    size_t need;
    size_t coord;

    if ((kex != NULL) && kex->keyInit && (out != NULL) && (outLen != NULL)) {
        coord = (size_t)kex->coordSz;
        need = 6u + (2u * coord) + kex->randLen;
        if (outSz < need) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        else {
            xLen = (word32)coord;
            yLen = (word32)coord;
            put_blen(out, coord);
            put_blen(out + 2u + coord, coord);
            if (wc_ecc_export_public_raw(&kex->key, out + 2u, &xLen,
                                         out + 4u + coord, &yLen) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else if ((xLen != coord) || (yLen != coord)) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                put_blen(out + 4u + (2u * coord), kex->randLen);
                memcpy(out + 6u + (2u * coord), kex->rand, kex->randLen);
                *outLen = need;
                ret = WOLFFDO_SUCCESS;
            }
        }
    }
    return ret;
}

static int get_field(const uint8_t* p, size_t len, size_t* pos,
                     const uint8_t** data, size_t* dataLen)
{
    int ret = WOLFFDO_E_PROTOCOL;
    size_t n;

    if ((*pos + 2u) <= len) {
        n = ((size_t)p[*pos] << 8) | p[*pos + 1u];
        if ((*pos + 2u + n) <= len) {
            *data = p + *pos + 2u;
            *dataLen = n;
            *pos += 2u + n;
            ret = WOLFFDO_SUCCESS;
        }
    }
    return ret;
}

int wolfFDO_KexEcdhDerive(WOLFFDO_KEX_ECDH* kex, int order,
                          const uint8_t* peer, size_t peerLen, uint8_t* shSe,
                          size_t shSeSz, size_t* shSeLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t pos = 0u;
    const uint8_t* x = NULL;
    const uint8_t* y = NULL;
    const uint8_t* r = NULL;
    size_t xLen = 0u;
    size_t yLen = 0u;
    size_t rLen = 0u;
    size_t coord;
    word32 secLen;
    ecc_key peerKey;
    int peerInit = 0;

    if ((kex != NULL) && kex->keyInit && (peer != NULL) && (shSe != NULL) &&
        (shSeLen != NULL)) {
        coord = (size_t)kex->coordSz;
        ret = get_field(peer, peerLen, &pos, &x, &xLen);
        if (ret == WOLFFDO_SUCCESS) {
            ret = get_field(peer, peerLen, &pos, &y, &yLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = get_field(peer, peerLen, &pos, &r, &rLen);
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((pos != peerLen) || (xLen != coord) || (yLen != coord) ||
             (rLen != kex->randLen))) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            (shSeSz < (coord + kex->randLen + rLen))) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (wc_ecc_init(&peerKey) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                peerInit = 1;
                if ((wc_ecc_import_unsigned(&peerKey, x, y, NULL,
                                            (kex->suite == WOLFFDO_KEX_ECDH256)
                                                ? ECC_SECP256R1
                                                : ECC_SECP384R1) != 0) ||
                    (wc_ecc_check_key(&peerKey) != 0)) {
                    ret = WOLFFDO_E_CRYPTO;
                }
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            secLen = (word32)coord;
            if ((wc_ecc_shared_secret(&kex->key, &peerKey, shSe,
                                      &secLen) != 0) ||
                (secLen != coord)) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (order == WOLFFDO_KEX_PEER_RAND_FIRST) {
                memcpy(shSe + coord, r, rLen);
                memcpy(shSe + coord + rLen, kex->rand, kex->randLen);
            }
            else {
                memcpy(shSe + coord, kex->rand, kex->randLen);
                memcpy(shSe + coord + kex->randLen, r, rLen);
            }
            *shSeLen = coord + kex->randLen + rLen;
        }
        if (peerInit) {
            wc_ecc_free(&peerKey);
        }
    }
    return ret;
}

void wolfFDO_KexEcdhFree(WOLFFDO_KEX_ECDH* kex)
{
    if (kex != NULL) {
        if (kex->keyInit) {
            wc_ecc_free(&kex->key);
        }
        wolfFDO_Zero(kex, sizeof(*kex));
    }
}

#ifndef NO_DH

/* RFC 3526 MODP groups 14 (2048-bit) and 15 (3072-bit), generator 2 */
static const uint8_t dhGroup14P[256] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2,
    0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6,
    0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D,
    0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9,
    0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11,
    0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D,
    0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05, 0x98, 0xDA, 0x48, 0x36,
    0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56,
    0x20, 0x85, 0x52, 0xBB, 0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D,
    0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04, 0xF1, 0x74, 0x6C, 0x08,
    0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2,
    0xEC, 0x07, 0xA2, 0x8F, 0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9,
    0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18, 0x39, 0x95, 0x49, 0x7C,
    0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF
};

static const uint8_t dhGroup15P[384] = {
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2,
    0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6,
    0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D,
    0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9,
    0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11,
    0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28, 0x66, 0x51, 0xEC, 0xE4, 0x5B, 0x3D,
    0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05, 0x98, 0xDA, 0x48, 0x36,
    0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8, 0xFD, 0x24, 0xCF, 0x5F,
    0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56,
    0x20, 0x85, 0x52, 0xBB, 0x9E, 0xD5, 0x29, 0x07, 0x70, 0x96, 0x96, 0x6D,
    0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04, 0xF1, 0x74, 0x6C, 0x08,
    0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46, 0x2E, 0x36, 0xCE, 0x3B,
    0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2,
    0xEC, 0x07, 0xA2, 0x8F, 0xB5, 0xC5, 0x5D, 0xF0, 0x6F, 0x4C, 0x52, 0xC9,
    0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18, 0x39, 0x95, 0x49, 0x7C,
    0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18, 0x98, 0xFA, 0x05, 0x10,
    0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAA, 0xC4, 0x2D, 0xAD, 0x33, 0x17, 0x0D,
    0x04, 0x50, 0x7A, 0x33, 0xA8, 0x55, 0x21, 0xAB, 0xDF, 0x1C, 0xBA, 0x64,
    0xEC, 0xFB, 0x85, 0x04, 0x58, 0xDB, 0xEF, 0x0A, 0x8A, 0xEA, 0x71, 0x57,
    0x5D, 0x06, 0x0C, 0x7D, 0xB3, 0x97, 0x0F, 0x85, 0xA6, 0xE1, 0xE4, 0xC7,
    0xAB, 0xF5, 0xAE, 0x8C, 0xDB, 0x09, 0x33, 0xD7, 0x1E, 0x8C, 0x94, 0xE0,
    0x4A, 0x25, 0x61, 0x9D, 0xCE, 0xE3, 0xD2, 0x26, 0x1A, 0xD2, 0xEE, 0x6B,
    0xF1, 0x2F, 0xFA, 0x06, 0xD9, 0x8A, 0x08, 0x64, 0xD8, 0x76, 0x02, 0x73,
    0x3E, 0xC8, 0x6A, 0x64, 0x52, 0x1F, 0x2B, 0x18, 0x17, 0x7B, 0x20, 0x0C,
    0xBB, 0xE1, 0x17, 0x57, 0x7A, 0x61, 0x5D, 0x6C, 0x77, 0x09, 0x88, 0xC0,
    0xBA, 0xD9, 0x46, 0xE2, 0x08, 0xE2, 0x4F, 0xA0, 0x74, 0xE5, 0xAB, 0x31,
    0x43, 0xDB, 0x5B, 0xFC, 0xE0, 0xFD, 0x10, 0x8E, 0x4B, 0x82, 0xD1, 0x20,
    0xA9, 0x3A, 0xD2, 0xCA, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

static const uint8_t dhGenerator[1] = { 0x02 };

int wolfFDO_KexDhInit(WOLFFDO_KEX_DH* kex, int suite, WC_RNG* rng,
                      uint8_t* param, size_t paramSz, size_t* paramLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    const uint8_t* p = NULL;
    word32 pubLen;
    size_t skip = 0u;

    if ((kex != NULL) && (rng != NULL) && (param != NULL) &&
        (paramLen != NULL)) {
        memset(kex, 0, sizeof(*kex));
        if (suite == WOLFFDO_KEX_DHKEXID14) {
            p = dhGroup14P;
            kex->pSz = sizeof(dhGroup14P);
        }
        else if (suite == WOLFFDO_KEX_DHKEXID15) {
            p = dhGroup15P;
            kex->pSz = sizeof(dhGroup15P);
        }
        ret = (p != NULL) ? WOLFFDO_SUCCESS : WOLFFDO_E_UNSUPPORTED;
        if ((ret == WOLFFDO_SUCCESS) && (paramSz < kex->pSz)) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            kex->suite = suite;
            if (wc_InitDhKey(&kex->key) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                kex->keyInit = 1;
                if (wc_DhSetKey(&kex->key, p, (word32)kex->pSz, dhGenerator,
                                (word32)sizeof(dhGenerator)) != 0) {
                    ret = WOLFFDO_E_CRYPTO;
                }
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            kex->privLen = (word32)sizeof(kex->priv);
            pubLen = (word32)kex->pSz;
            if (wc_DhGenerateKeyPair(&kex->key, rng, kex->priv, &kex->privLen,
                                     param, &pubLen) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* the parameter is a big-endian integer without leading zeros */
            while ((skip + 1u < pubLen) && (param[skip] == 0u)) {
                skip++;
            }
            if (skip > 0u) {
                memmove(param, param + skip, pubLen - skip);
            }
            *paramLen = pubLen - skip;
        }
        if (ret != WOLFFDO_SUCCESS) {
            wolfFDO_KexDhFree(kex);
        }
    }
    return ret;
}

int wolfFDO_KexDhDerive(WOLFFDO_KEX_DH* kex, const uint8_t* peer,
                        size_t peerLen, uint8_t* shSe, size_t shSeSz,
                        size_t* shSeLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    word32 agreeLen;
    size_t i;
    uint8_t acc;

    if ((kex != NULL) && kex->keyInit && (peer != NULL) && (peerLen > 0u) &&
        (peerLen <= kex->pSz) && (shSe != NULL) && (shSeLen != NULL)) {
        if (shSeSz < kex->pSz) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        else {
            agreeLen = (word32)kex->pSz;
            /* 1 < xB < p-1: the secret cannot land in the order-2 subgroup */
            if ((wc_DhCheckPubKey(&kex->key, peer, (word32)peerLen) != 0) ||
                (wc_DhAgree_ct(&kex->key, shSe, &agreeLen, kex->priv,
                               kex->privLen, peer, (word32)peerLen) != 0)) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                /* ShSe is the secret at the modulus length */
                if (agreeLen < kex->pSz) {
                    memmove(shSe + (kex->pSz - agreeLen), shSe, agreeLen);
                    memset(shSe, 0, kex->pSz - agreeLen);
                }
                /* reject the degenerate secrets 0 and 1 */
                acc = 0u;
                for (i = 0u; i + 1u < kex->pSz; i++) {
                    acc |= shSe[i];
                }
                acc |= (uint8_t)(shSe[kex->pSz - 1u] & 0xFEu);
                ret = (acc == 0u) ? WOLFFDO_E_CRYPTO : WOLFFDO_SUCCESS;
                *shSeLen = kex->pSz;
            }
        }
    }
    return ret;
}

void wolfFDO_KexDhFree(WOLFFDO_KEX_DH* kex)
{
    if (kex != NULL) {
        if (kex->keyInit) {
            wc_FreeDhKey(&kex->key);
        }
        wolfFDO_Zero(kex, sizeof(*kex));
    }
}

#endif /* !NO_DH */

#ifdef WOLFFDO_HAVE_MLKEM

int wolfFDO_KexMlKemInit(WOLFFDO_KEX_MLKEM* kex, int suite, WC_RNG* rng,
                         uint8_t* param, size_t paramSz, size_t* paramLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t off = 0u;
    word32 ekLen = 0u;

    if ((kex != NULL) && (rng != NULL) && (param != NULL) &&
        (paramLen != NULL) &&
        ((suite == WOLFFDO_KEX_MLKEM768) ||
         (suite == WOLFFDO_KEX_ECDH256_MLKEM768))) {
        memset(kex, 0, sizeof(*kex));
        kex->suite = suite;
        kex->hybrid = (suite == WOLFFDO_KEX_ECDH256_MLKEM768);
        ret = WOLFFDO_SUCCESS;
        if (kex->hybrid) {
            ret = wolfFDO_KexEcdhInit(&kex->ecdh, WOLFFDO_KEX_ECDH256, rng);
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_KexEcdhGetParam(&kex->ecdh, param, paramSz,
                                              &off);
            }
            if ((ret == WOLFFDO_SUCCESS) && (off != WOLFFDO_ECDH256_PARAM_SZ)) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((paramSz - off) < WOLFFDO_MLKEM768_EK_SZ)) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (wc_MlKemKey_Init(&kex->key, WC_ML_KEM_768, NULL,
                                 INVALID_DEVID) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                kex->keyInit = 1;
                if ((wc_MlKemKey_MakeKey(&kex->key, rng) != 0) ||
                    (wc_MlKemKey_PublicKeySize(&kex->key, &ekLen) != 0) ||
                    (ekLen != WOLFFDO_MLKEM768_EK_SZ) ||
                    (wc_MlKemKey_EncodePublicKey(&kex->key, param + off,
                                                 ekLen) != 0)) {
                    ret = WOLFFDO_E_CRYPTO;
                }
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            *paramLen = off + ekLen;
        }
        else {
            wolfFDO_KexMlKemFree(kex);
        }
    }
    return ret;
}

int wolfFDO_KexMlKemDerive(WOLFFDO_KEX_MLKEM* kex, const uint8_t* peer,
                           size_t peerLen, uint8_t* shSe, size_t shSeSz,
                           size_t* shSeLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t off = 0u;
    size_t ecdhLen = 0u;

    if ((kex != NULL) && kex->keyInit && (peer != NULL) && (shSe != NULL) &&
        (shSeLen != NULL)) {
        ret = WOLFFDO_SUCCESS;
        if (kex->hybrid) {
            if (peerLen < WOLFFDO_ECDH256_PARAM_SZ) {
                ret = WOLFFDO_E_PROTOCOL;
            }
            else {
                ret = wolfFDO_KexEcdhDerive(&kex->ecdh, WOLFFDO_KEX_PEER_RAND_FIRST,
                                            peer, WOLFFDO_ECDH256_PARAM_SZ,
                                            shSe, shSeSz, &ecdhLen);
                off = WOLFFDO_ECDH256_PARAM_SZ;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            ((peerLen - off) != WOLFFDO_MLKEM768_CT_SZ)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            (shSeSz < (ecdhLen + WOLFFDO_MLKEM_SS_SZ))) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (wc_MlKemKey_Decapsulate(&kex->key, shSe + ecdhLen, peer + off,
                                        WOLFFDO_MLKEM768_CT_SZ) != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
            else {
                *shSeLen = ecdhLen + WOLFFDO_MLKEM_SS_SZ;
            }
        }
    }
    return ret;
}

void wolfFDO_KexMlKemFree(WOLFFDO_KEX_MLKEM* kex)
{
    if (kex != NULL) {
        if (kex->keyInit) {
            wc_MlKemKey_Free(&kex->key);
        }
        wolfFDO_KexEcdhFree(&kex->ecdh);
        wolfFDO_Zero(kex, sizeof(*kex));
    }
}

#endif /* WOLFFDO_HAVE_MLKEM */
