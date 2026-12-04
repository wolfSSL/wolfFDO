/* key_sw.c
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
#include <wolffdo/port/key_sw.h>

static int sw_hmac_gen(void* ctx, int32_t hmacType, const uint8_t* oldRef,
                       size_t oldRefLen, uint8_t* ref, size_t refSz,
                       size_t* refLen)
{
    WOLFFDO_KEY_SW* k = (WOLFFDO_KEY_SW*)ctx;
    size_t len = (hmacType == WOLFFDO_HMAC_SHA384) ? 64u : 16u;
    int ret = -1;

    (void)oldRef;
    (void)oldRefLen;
    if ((k != NULL) && (k->rng != NULL) && (refSz >= len)) {
        if (wc_RNG_GenerateBlock(k->rng, ref, (word32)len) == 0) {
            *refLen = len;
            ret = 0;
        }
    }
    return ret;
}

static int sw_hmac(void* ctx, int32_t hmacType, const uint8_t* ref,
                   size_t refLen, const uint8_t* data, size_t len,
                   WOLFFDO_HASH* out)
{
    (void)ctx;
    return (wolfFDO_Hmac(hmacType, ref, refLen, data, len, out) ==
            WOLFFDO_SUCCESS) ? 0 : -1;
}

static int sw_sign(void* ctx, int32_t alg, const uint8_t* tbs, size_t tbsSz,
                   uint8_t* sig, size_t sigSz, size_t* sigLen)
{
    WOLFFDO_KEY_SW* k = (WOLFFDO_KEY_SW*)ctx;
    mp_int r;
    mp_int s;
    size_t n;
    int ret = -1;

    if ((k != NULL) && (k->devKey != NULL) && (k->rng != NULL)) {
        n = (size_t)wc_ecc_size(k->devKey);
        /* the algorithm must be the one this key is for */
        if (((alg == WOLFFDO_SG_ES256) && (n != 32u)) ||
            ((alg == WOLFFDO_SG_ES384) && (n != 48u)) ||
            ((alg != WOLFFDO_SG_ES256) && (alg != WOLFFDO_SG_ES384))) {
            n = 0u;
        }
        if ((n > 0u) && (sigSz >= (2u * n)) &&
            (mp_init_multi(&r, &s, NULL, NULL, NULL, NULL) == 0)) {
            ret = wc_ecc_sign_hash_ex(tbs, (word32)tbsSz, k->rng, k->devKey,
                                      &r, &s);
            if (ret == 0) {
                ret = mp_to_unsigned_bin_len(&r, sig, (int)n);
            }
            if (ret == 0) {
                ret = mp_to_unsigned_bin_len(&s, sig + n, (int)n);
            }
            if (ret == 0) {
                *sigLen = 2u * n;
            }
            mp_clear(&r);
            mp_clear(&s);
        }
    }
    return ret;
}

const WOLFFDO_KEY_CB wolfFDO_KeySw = { sw_hmac_gen, sw_hmac, sw_sign };

int wolfFDO_KeySwInit(WOLFFDO_KEY_SW* k, WC_RNG* rng, ecc_key* devKey)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((k != NULL) && (rng != NULL)) {
        k->rng = rng;
        k->devKey = devKey;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
