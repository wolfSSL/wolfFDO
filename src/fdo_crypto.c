/* fdo_crypto.c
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
#include <wolfssl/wolfcrypt/sha256.h>
#include <wolfssl/wolfcrypt/sha512.h>
#include <wolfssl/wolfcrypt/hmac.h>
#include <wolfssl/wolfcrypt/memory.h>

static const char kdfLabel[] = "FIDO-KDF";
static const char kdfContext[] = "AutomaticOnboardTunnel";

void wolfFDO_Zero(void* mem, size_t len)
{
    if ((mem != NULL) && (len > 0u)) {
        wc_ForceZero(mem, len);
    }
}

int wolfFDO_Hash(int32_t type, const uint8_t* data, size_t len,
                 WOLFFDO_HASH* out)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((out != NULL) && ((data != NULL) || (len == 0u))) {
        switch (type) {
            case WOLFFDO_HASH_SHA256:
                ret = wc_Sha256Hash(data, (word32)len, out->val);
                break;
#ifndef WOLFFDO_NO_SHA384
            case WOLFFDO_HASH_SHA384:
                ret = wc_Sha384Hash(data, (word32)len, out->val);
                break;
#endif
            default:
                ret = WOLFFDO_E_UNSUPPORTED;
                break;
        }
        if (ret == 0) {
            out->type = type;
            out->len = (size_t)wolfFDO_HashLen(type);
        }
        else if (ret != WOLFFDO_E_UNSUPPORTED) {
            ret = WOLFFDO_E_CRYPTO;
        }
    }
    return ret;
}

int wolfFDO_HashInto(int32_t type, const uint8_t* data, size_t len,
                     uint8_t* out, size_t outSz, size_t* outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFFDO_HASH h;

    if (out != NULL) {
        ret = wolfFDO_Hash(type, data, len, &h);
        if ((ret == WOLFFDO_SUCCESS) && (h.len > outSz)) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(out, h.val, h.len);
            if (outLen != NULL) {
                *outLen = h.len;
            }
        }
    }
    return ret;
}

static int hmac_type_to_wc(int32_t type)
{
    int wcType = -1;

    if (type == WOLFFDO_HMAC_SHA256) {
        wcType = WC_SHA256;
    }
#ifndef WOLFFDO_NO_SHA384
    else if (type == WOLFFDO_HMAC_SHA384) {
        wcType = WC_SHA384;
    }
#endif
    return wcType;
}

int wolfFDO_Hmac(int32_t type, const uint8_t* key, size_t keyLen,
                 const uint8_t* data, size_t len, WOLFFDO_HASH* out)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int wcType;
    Hmac hmac;

    if ((out != NULL) && (key != NULL) && ((data != NULL) || (len == 0u))) {
        wcType = hmac_type_to_wc(type);
        if (wcType < 0) {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
        else {
            ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
            if (ret == 0) {
                ret = wc_HmacSetKey(&hmac, wcType, key, (word32)keyLen);
                if (ret == 0) {
                    ret = wc_HmacUpdate(&hmac, data, (word32)len);
                }
                if (ret == 0) {
                    ret = wc_HmacFinal(&hmac, out->val);
                }
                wc_HmacFree(&hmac);
                wolfFDO_Zero(&hmac, sizeof(hmac));
            }
            if (ret == 0) {
                out->type = type;
                out->len = (size_t)wolfFDO_HashLen(type);
            }
            else {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
    }
    return ret;
}

int wolfFDO_Kdf(int32_t hmacType, const uint8_t* shSe, size_t shSeLen,
                const uint8_t* contextRand, size_t contextRandLen,
                uint8_t* out, size_t outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int wcType;
    size_t blockLen;
    size_t done = 0u;
    uint8_t counter = 1u;
    uint8_t lstr[2];
    uint8_t block[WOLFFDO_MAX_HASH_SZ];
    Hmac hmac;

    if ((shSe != NULL) && ((contextRand != NULL) || (contextRandLen == 0u)) &&
        (out != NULL) && (outLen > 0u) && ((outLen * 8u) <= 0xFFFFu)) {
        wcType = hmac_type_to_wc(hmacType);
        blockLen = (size_t)wolfFDO_HashLen(hmacType);
        if (wcType < 0) {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
        else if (outLen > (255u * blockLen)) {
            /* single-byte counter */
            ret = WOLFFDO_E_LIMIT;
        }
        else {
            lstr[0] = (uint8_t)((outLen * 8u) >> 8);
            lstr[1] = (uint8_t)(outLen * 8u);
            ret = 0;
            while ((ret == 0) && (done < outLen)) {
                size_t take = outLen - done;
                ret = wc_HmacInit(&hmac, NULL, INVALID_DEVID);
                if (ret == 0) {
                    ret = wc_HmacSetKey(&hmac, wcType, shSe, (word32)shSeLen);
                    if (ret == 0) {
                        ret = wc_HmacUpdate(&hmac, &counter, 1u);
                    }
                    if (ret == 0) {
                        ret = wc_HmacUpdate(&hmac, (const byte*)kdfLabel,
                                            (word32)(sizeof(kdfLabel) - 1u));
                    }
                    if (ret == 0) {
                        const byte zero = 0u;
                        ret = wc_HmacUpdate(&hmac, &zero, 1u);
                    }
                    if (ret == 0) {
                        ret = wc_HmacUpdate(&hmac, (const byte*)kdfContext,
                                            (word32)(sizeof(kdfContext) - 1u));
                    }
                    if ((ret == 0) && (contextRandLen > 0u)) {
                        ret = wc_HmacUpdate(&hmac, contextRand,
                                            (word32)contextRandLen);
                    }
                    if (ret == 0) {
                        ret = wc_HmacUpdate(&hmac, lstr, 2u);
                    }
                    if (ret == 0) {
                        ret = wc_HmacFinal(&hmac, block);
                    }
                    wc_HmacFree(&hmac);
                    wolfFDO_Zero(&hmac, sizeof(hmac));
                }
                if (ret == 0) {
                    if (take > blockLen) {
                        take = blockLen;
                    }
                    memcpy(out + done, block, take);
                    done += take;
                    counter++;
                }
            }
            wolfFDO_Zero(block, sizeof(block));
            if (ret != 0) {
                ret = WOLFFDO_E_CRYPTO;
            }
        }
    }
    return ret;
}

int wolfFDO_HashInit(WOLFFDO_HASH_CTX* ctx, int32_t type)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if (ctx != NULL) {
        if (type == WOLFFDO_HASH_SHA256) {
            ret = (wc_InitSha256(&ctx->u.sha256) == 0) ? WOLFFDO_SUCCESS
                                                        : WOLFFDO_E_CRYPTO;
        }
#ifndef WOLFFDO_NO_SHA384
        else if (type == WOLFFDO_HASH_SHA384) {
            ret = (wc_InitSha384(&ctx->u.sha384) == 0) ? WOLFFDO_SUCCESS
                                                        : WOLFFDO_E_CRYPTO;
        }
#endif
        else {
            ret = WOLFFDO_E_UNSUPPORTED;
        }
        ctx->type = (ret == WOLFFDO_SUCCESS) ? type : 0;
    }
    return ret;
}

int wolfFDO_HashUpdate(WOLFFDO_HASH_CTX* ctx, const uint8_t* data, size_t len)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && ((data != NULL) || (len == 0u))) {
        if (ctx->type == WOLFFDO_HASH_SHA256) {
            ret = wc_Sha256Update(&ctx->u.sha256, data, (word32)len);
        }
#ifndef WOLFFDO_NO_SHA384
        else if (ctx->type == WOLFFDO_HASH_SHA384) {
            ret = wc_Sha384Update(&ctx->u.sha384, data, (word32)len);
        }
#endif
        else {
            ret = 1;
        }
        ret = (ret == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    }
    return ret;
}

int wolfFDO_HashFinal(WOLFFDO_HASH_CTX* ctx, WOLFFDO_HASH* out)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (out != NULL)) {
        out->type = ctx->type;
        if (ctx->type == WOLFFDO_HASH_SHA256) {
            out->len = 32u;
            ret = wc_Sha256Final(&ctx->u.sha256, out->val);
            wc_Sha256Free(&ctx->u.sha256);
        }
#ifndef WOLFFDO_NO_SHA384
        else if (ctx->type == WOLFFDO_HASH_SHA384) {
            out->len = 48u;
            ret = wc_Sha384Final(&ctx->u.sha384, out->val);
            wc_Sha384Free(&ctx->u.sha384);
        }
#endif
        else {
            ret = 1;
        }
        ret = (ret == 0) ? WOLFFDO_SUCCESS : WOLFFDO_E_CRYPTO;
    }
    return ret;
}

int wolfFDO_Hash2(int32_t type, const uint8_t* a, size_t aLen,
                  const uint8_t* b, size_t bLen, WOLFFDO_HASH* out)
{
    WOLFFDO_HASH_CTX ctx;
    int ret;

    ret = wolfFDO_HashInit(&ctx, type);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashUpdate(&ctx, a, aLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashUpdate(&ctx, b, bLen);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_HashFinal(&ctx, out);
    }
    return ret;
}

int wolfFDO_CtEqual(const uint8_t* a, const uint8_t* b, size_t len)
{
    uint8_t d = 0u;
    size_t i;

    if ((a == NULL) || (b == NULL) || (len == 0u)) {
        return 0;
    }
    for (i = 0u; i < len; i++) {
        d |= (uint8_t)(a[i] ^ b[i]);
    }
    return (d == 0u);
}
