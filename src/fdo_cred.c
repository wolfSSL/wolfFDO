/* fdo_cred.c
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
#include "fdo_internal.h"

/* Image layout: "WFDO" | ver u8 | gen u32 BE | len u16 BE | crc32 BE | body.
 * The CRC covers ver, gen, len and the body, so a header written before the
 * body (or a torn write) never verifies. Body = [DCActive, DCProtVer,
 * hmacType, DCDeviceInfo, DCGuid, DCRVInfo, DCPubKeyHash, hmacRef]. */
#define CRED_MAGIC   "WFDO"
#define CRED_VER     2u
#define CRED_ITEMS   8u

uint32_t wolfFDO_Crc32(uint32_t crc, const uint8_t* data, size_t len)
{
    size_t i;
    int b;

    crc = ~crc;
    for (i = 0u; i < len; i++) {
        crc ^= data[i];
        for (b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (0u - (crc & 1u)));
        }
    }
    return ~crc;
}

int wolfFDO_CredSerialize(const WOLFFDO_CRED* cred, uint8_t* out, size_t outSz,
                          size_t* outLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    size_t bodyLen;
    uint32_t crc;

    if ((cred != NULL) && (out != NULL) && (outLen != NULL) &&
        (outSz > WOLFFDO_CRED_HDR_SZ) &&
        (cred->deviceInfoLen <= WOLFFDO_MAX_DEVINFO_SZ) &&
        (cred->rvInfoLen <= WOLFFDO_MAX_RVINFO_SZ) &&
        (cred->hmacRefLen <= WOLFFDO_MAX_HMACREF_SZ)) {
        ret = wc_CBOR_EncoderInit(&ctx, out + WOLFFDO_CRED_HDR_SZ,
                                  outSz - WOLFFDO_CRED_HDR_SZ);
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeArrayStart(&ctx, CRED_ITEMS);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = cred->active ? wc_CBOR_EncodeTrue(&ctx)
                               : wc_CBOR_EncodeFalse(&ctx);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeUint(&ctx, cred->protVer);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeInt(&ctx, cred->hmacType);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)cred->deviceInfo,
                                     cred->deviceInfoLen);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(&ctx, cred->guid, WOLFFDO_GUID_SZ);
        }
        if (ret == WOLFCOSE_SUCCESS) {
            ret = wc_CBOR_EncodeBstr(&ctx, cred->rvInfo, cred->rvInfoLen);
        }
        ret = wolfFDO_CborErr(ret);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashEncode(&ctx, &cred->pubKeyHash);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, cred->hmacRef,
                                              cred->hmacRefLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            bodyLen = ctx.idx;
            if (bodyLen > 0xFFFFu) {
                ret = WOLFFDO_E_LIMIT;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(out, CRED_MAGIC, 4u);
            out[4] = CRED_VER;
            out[5] = (uint8_t)(cred->gen >> 24);
            out[6] = (uint8_t)(cred->gen >> 16);
            out[7] = (uint8_t)(cred->gen >> 8);
            out[8] = (uint8_t)cred->gen;
            out[9] = (uint8_t)(bodyLen >> 8);
            out[10] = (uint8_t)bodyLen;
            crc = wolfFDO_Crc32(0u, out + 4, 7u);
            crc = wolfFDO_Crc32(crc, out + WOLFFDO_CRED_HDR_SZ, bodyLen);
            out[11] = (uint8_t)(crc >> 24);
            out[12] = (uint8_t)(crc >> 16);
            out[13] = (uint8_t)(crc >> 8);
            out[14] = (uint8_t)crc;
            *outLen = WOLFFDO_CRED_HDR_SZ + bodyLen;
        }
    }
    return ret;
}

/* The header of an image: magic, version, length and CRC; the generation
 * and body length on success. */
static int cred_header(const uint8_t* in, size_t inLen, uint32_t* gen,
                       size_t* bodyLen)
{
    int ret = WOLFFDO_E_CBOR;
    uint32_t crc;
    uint32_t want;

    if ((inLen >= WOLFFDO_CRED_HDR_SZ) &&
        (memcmp(in, CRED_MAGIC, 4u) == 0) && (in[4] == CRED_VER)) {
        *bodyLen = ((size_t)in[9] << 8) | in[10];
        if ((WOLFFDO_CRED_HDR_SZ + *bodyLen) <= inLen) {
            crc = wolfFDO_Crc32(0u, in + 4, 7u);
            crc = wolfFDO_Crc32(crc, in + WOLFFDO_CRED_HDR_SZ, *bodyLen);
            want = ((uint32_t)in[11] << 24) | ((uint32_t)in[12] << 16) |
                   ((uint32_t)in[13] << 8) | in[14];
            if (crc == want) {
                *gen = ((uint32_t)in[5] << 24) | ((uint32_t)in[6] << 16) |
                       ((uint32_t)in[7] << 8) | in[8];
                ret = WOLFFDO_SUCCESS;
            }
        }
    }
    return ret;
}

int wolfFDO_CredParse(const uint8_t* in, size_t inLen, WOLFFDO_CRED* cred)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFCOSE_CBOR_CTX ctx;
    size_t bodyLen = 0u;
    uint32_t gen = 0u;
    uint64_t v = 0u;
    int64_t t = 0;
    const uint8_t* s = NULL;
    size_t sLen = 0u;

    if ((in != NULL) && (cred != NULL)) {
        ret = cred_header(in, inLen, &gen, &bodyLen);
        if (ret == WOLFFDO_SUCCESS) {
            memset(cred, 0, sizeof(*cred));
            cred->gen = gen;
            ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx,
                                                      in + WOLFFDO_CRED_HDR_SZ,
                                                      bodyLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborExpectArray(&ctx, CRED_ITEMS);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborDecodeBool(&ctx, &cred->active);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&ctx, &v));
            if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFu)) {
                ret = WOLFFDO_E_CBOR;
            }
            cred->protVer = (uint16_t)v;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeInt(&ctx, &t));
            if ((ret == WOLFFDO_SUCCESS) && (t != WOLFFDO_HMAC_SHA256) &&
                (t != WOLFFDO_HMAC_SHA384)) {
                ret = WOLFFDO_E_CBOR;
            }
            cred->hmacType = (int32_t)t;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&ctx, &s, &sLen));
            if ((ret == WOLFFDO_SUCCESS) && (sLen > WOLFFDO_MAX_DEVINFO_SZ)) {
                ret = WOLFFDO_E_LIMIT;
            }
            if (ret == WOLFFDO_SUCCESS) {
                memcpy(cred->deviceInfo, s, sLen);
                cred->deviceInfoLen = sLen;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborDecodeFixedBstr(&ctx, cred->guid,
                                              WOLFFDO_GUID_SZ);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &s, &sLen));
            if ((ret == WOLFFDO_SUCCESS) && (sLen > WOLFFDO_MAX_RVINFO_SZ)) {
                ret = WOLFFDO_E_LIMIT;
            }
            if (ret == WOLFFDO_SUCCESS) {
                memcpy(cred->rvInfo, s, sLen);
                cred->rvInfoLen = sLen;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_HashDecode(&ctx, &cred->pubKeyHash);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&ctx, &s, &sLen));
            if ((ret == WOLFFDO_SUCCESS) && (sLen > WOLFFDO_MAX_HMACREF_SZ)) {
                ret = WOLFFDO_E_LIMIT;
            }
            if (ret == WOLFFDO_SUCCESS) {
                memcpy(cred->hmacRef, s, sLen);
                cred->hmacRefLen = sLen;
            }
        }
        if ((ret == WOLFFDO_SUCCESS) && (ctx.idx != ctx.bufSz)) {
            ret = WOLFFDO_E_CBOR;
        }
        if (ret != WOLFFDO_SUCCESS) {
            wolfFDO_Zero(cred, sizeof(*cred));
        }
    }
    return ret;
}

/* Returns the slot holding the newest valid image, or -1; readErr is set
 * when a slot could not be read at all. The slots are judged by their
 * headers; the winner is parsed into cred when one is wanted, and a body
 * that does not decode drops that slot in favor of the other. */
static int cred_find_newest(const WOLFFDO_CRED_CB* cb, void* ctx,
                            uint8_t* scratch, size_t scratchSz,
                            WOLFFDO_CRED* cred, uint32_t* gen, int* readErr)
{
    int best = -1;
    int skip = -1;
    int slot;
    int rd;
    int attempt;
    size_t len = 0u;
    size_t bodyLen = 0u;
    uint32_t g = 0u;

    for (attempt = 0; attempt < 2; attempt++) {
        best = -1;
        for (slot = 0; slot < 2; slot++) {
            if (slot == skip) {
                continue;
            }
            rd = cb->read(ctx, slot, scratch, scratchSz, &len);
            if ((rd != 0) && (readErr != NULL)) {
                *readErr = 1;
            }
            if ((rd == 0) &&
                (cred_header(scratch, len, &g, &bodyLen) == WOLFFDO_SUCCESS) &&
                ((best < 0) || (g > *gen))) {
                best = slot;
                *gen = g;
            }
        }
        if ((best < 0) || (cred == NULL)) {
            break;
        }
        if ((cb->read(ctx, best, scratch, scratchSz, &len) == 0) &&
            (wolfFDO_CredParse(scratch, len, cred) == WOLFFDO_SUCCESS)) {
            break;
        }
        skip = best;
        best = -1;
    }
    return best;
}

int wolfFDO_CredLoad(const WOLFFDO_CRED_CB* cb, void* ctx, WOLFFDO_CRED* cred,
                     uint8_t* scratch, size_t scratchSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    uint32_t gen = 0u;
    int readErr = 0;

    if ((cb != NULL) && (cb->read != NULL) && (cred != NULL) &&
        (scratch != NULL)) {
        if (cred_find_newest(cb, ctx, scratch, scratchSz, cred, &gen,
                             &readErr) >= 0) {
            ret = WOLFFDO_SUCCESS;
        }
        else {
            ret = readErr ? WOLFFDO_E_STORAGE : WOLFFDO_E_NOT_FOUND;
        }
        wolfFDO_Zero(scratch, scratchSz);
    }
    return ret;
}

int wolfFDO_CredStore(const WOLFFDO_CRED_CB* cb, void* ctx, WOLFFDO_CRED* cred,
                      uint8_t* scratch, size_t scratchSz)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    int newest;
    int target;
    uint32_t gen = 0u;
    uint32_t oldGen;
    size_t len = 0u;
    size_t back = 0u;

    if ((cb != NULL) && (cb->read != NULL) && (cb->write != NULL) &&
        (cred != NULL) && (scratch != NULL)) {
        newest = cred_find_newest(cb, ctx, scratch, scratchSz, NULL, &gen,
                                  NULL);
        target = (newest == 0) ? 1 : 0;
        oldGen = cred->gen;
        cred->gen = (newest < 0) ? 1u : (gen + 1u);
        ret = wolfFDO_CredSerialize(cred, scratch, scratchSz, &len);
        /* the read-back goes into the upper half of scratch, so nothing is
         * written unless the whole image fits in the lower half */
        if ((ret == WOLFFDO_SUCCESS) && (len > (scratchSz / 2u))) {
            ret = WOLFFDO_E_BUFFER_SMALL;
        }
        if (ret == WOLFFDO_SUCCESS) {
            if (cb->write(ctx, target, scratch, len) != 0) {
                ret = WOLFFDO_E_STORAGE;
            }
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* compare byte for byte; a backend may return the whole slot, so
             * only the image counts */
            uint8_t* half = scratch + (scratchSz / 2u);
            size_t halfSz = scratchSz - (scratchSz / 2u);
            if ((cb->read(ctx, target, half, halfSz, &back) != 0) ||
                (back < len) || (memcmp(scratch, half, len) != 0)) {
                ret = WOLFFDO_E_STORAGE;
            }
        }
        if (ret != WOLFFDO_SUCCESS) {
            cred->gen = oldGen;
        }
        wolfFDO_Zero(scratch, scratchSz);
    }
    return ret;
}

int wolfFDO_CredErase(const WOLFFDO_CRED_CB* cb, void* ctx)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((cb != NULL) && (cb->erase != NULL)) {
        ret = WOLFFDO_SUCCESS;
        if ((cb->erase(ctx, 0) != 0) || (cb->erase(ctx, 1) != 0)) {
            ret = WOLFFDO_E_STORAGE;
        }
    }
    return ret;
}
