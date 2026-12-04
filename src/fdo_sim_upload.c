/* fdo_sim_upload.c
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

/* fdo.upload device module (fdo-sim): the Owner sends active, need-sha and
 * the name of a file; the device answers active, then length, the data a
 * chunk per round, and sha-384 when it was asked for. */

#include <string.h>
#include "fdo_to2_internal.h"

#ifndef WOLFFDO_NO_UPLOAD

#define UL_MODULE "fdo.upload"
#define UL_DATA   UL_MODULE ":data"

static void ul_reset(WOLFFDO_UPLOAD* ul)
{
    WOLFFDO_HASH h;

    if (ul->open) {
        (void)wolfFDO_HashFinal(&ul->hash, &h);
        if (ul->src->close != NULL) {
            ul->src->close(ul->srcCtx);
        }
    }
    ul->needSha = 0;
    ul->open = 0;
    ul->length = 0u;
    ul->sent = 0u;
}

static int ul_start(WOLFFDO_UPLOAD* ul, WOLFFDO_TO2* to2, const char* name,
                    size_t nameLen)
{
    int needSha = ul->needSha;
    uint32_t length = 0u;
    int ret;

    ul_reset(ul);
    ul->needSha = needSha;
    ret = (ul->src->open(ul->srcCtx, name, nameLen, &length) == 0)
              ? WOLFFDO_SUCCESS : WOLFFDO_E_NOT_FOUND;
    if (ret == WOLFFDO_SUCCESS) {
        ul->open = 1;
        ul->length = length;
        ret = wolfFDO_HashInit(&ul->hash, WOLFFDO_HASH_SHA384);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2QueueInt(to2, UL_MODULE ":length", (int64_t)length);
    }
    if (ret != WOLFFDO_SUCCESS) {
        ul_reset(ul);
    }
    return ret;
}

/* One chunk per round, queued only once the last one has gone, so each
 * goes out whole; the SHA-384 follows the last chunk. */
static int ul_poll(void* ctx, WOLFFDO_TO2* to2, int* busy)
{
    WOLFFDO_UPLOAD* ul = (WOLFFDO_UPLOAD*)ctx;
    WOLFFDO_HASH h;
    size_t want;
    size_t got = 0u;
    int ret = WOLFFDO_SUCCESS;

    if (ul->open && (to2->outCount == 0u)) {
        if (ul->sent < ul->length) {
            want = wolfFDO_To2BstrRoom(to2, sizeof(UL_DATA) - 1u);
            if (want > sizeof(ul->chunk)) {
                want = sizeof(ul->chunk);
            }
            if (want > (size_t)(ul->length - ul->sent)) {
                want = (size_t)(ul->length - ul->sent);
            }
            if (want == 0u) {
                ret = WOLFFDO_E_LIMIT;
            }
            else if ((ul->src->read(ul->srcCtx, ul->chunk, want, &got) != 0) ||
                     (got == 0u) || (got > want)) {
                ret = WOLFFDO_E_STORAGE;
            }
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_HashUpdate(&ul->hash, ul->chunk, got);
            }
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_To2QueueBstr(to2, UL_DATA, ul->chunk, got);
                ul->sent += (uint32_t)got;
            }
        }
        else {
            ret = wolfFDO_HashFinal(&ul->hash, &h);
            ul->open = 0;
            if (ul->src->close != NULL) {
                ul->src->close(ul->srcCtx);
            }
            if ((ret == WOLFFDO_SUCCESS) && ul->needSha) {
                ret = wolfFDO_To2QueueBstr(to2, UL_MODULE ":sha-384", h.val,
                                           h.len);
            }
            ul->needSha = 0;
        }
        if (ret != WOLFFDO_SUCCESS) {
            ul_reset(ul);
        }
    }
    *busy = ul->open;
    return ret;
}

static int ul_recv(void* ctx, WOLFFDO_TO2* to2, const char* msg, size_t msgLen,
                   const uint8_t* val, size_t valLen)
{
    WOLFFDO_UPLOAD* ul = (WOLFFDO_UPLOAD*)ctx;
    WOLFCOSE_CBOR_CTX dec;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    int flag = 0;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&dec, val, valLen));
    if (ret != WOLFFDO_SUCCESS) {
        /* unreachable: val is a decoded item */
    }
    else if (wolfFDO_StrIs(msg, msgLen, "active")) {
        ret = wolfFDO_CborDecodeBool(&dec, &flag);
        ul_reset(ul);
        if ((ret == WOLFFDO_SUCCESS) && flag) {
            ret = wolfFDO_To2QueueBool(to2, UL_MODULE ":active", 1);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "need-sha")) {
        ret = wolfFDO_CborDecodeBool(&dec, &ul->needSha);
    }
    else if (wolfFDO_StrIs(msg, msgLen, "name")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&dec, &p, &pLen));
        if (ret == WOLFFDO_SUCCESS) {
            ret = ul_start(ul, to2, (const char*)p, pLen);
        }
    }
    else {
        /* unknown message to a supported module: parse and ignore */
    }
    return ret;
}

/* a file still open when TO2 ends is closed */
static void ul_end(void* ctx)
{
    ul_reset((WOLFFDO_UPLOAD*)ctx);
}

int wolfFDO_UploadInit(WOLFFDO_UPLOAD* ul, const WOLFFDO_UL_SOURCE* src,
                       void* srcCtx, WOLFFDO_MODULE* mod)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ul != NULL) && (src != NULL) && (src->open != NULL) &&
        (src->read != NULL) && (mod != NULL)) {
        memset(ul, 0, sizeof(*ul));
        ul->src = src;
        ul->srcCtx = srcCtx;
        mod->name = UL_MODULE;
        mod->recv = ul_recv;
        mod->poll = ul_poll;
        mod->end = ul_end;
        mod->ctx = ul;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

#endif /* !WOLFFDO_NO_UPLOAD */
