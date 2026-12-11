/* fdo_sim_download.c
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

/* fdo.download device module (fdo-sim): the Owner sends active, name,
 * length, sha-384 and data chunks; the device answers active and, once the
 * announced length has arrived, done with the byte count or -1. */

#include <string.h>
#include "fdo_internal.h"

#if !defined(WOLFFDO_NO_DOWNLOAD) || !defined(WOLFFDO_NO_WGET) || \
    defined(WOLFFDO_HAVE_BMO)
WOLFFDO_DL_SHARED int wolfFDO_DlStreamBegin(WOLFFDO_DL_STREAM* s,
                                            const char* name, size_t nameLen,
                                            uint32_t length, int32_t hashType)
{
    WOLFFDO_HASH h;
    int ret;

    s->written = 0u;
    ret = wolfFDO_HashInit(&s->hash, hashType);
    if ((ret == WOLFFDO_SUCCESS) && (s->sink->begin != NULL) &&
        (s->sink->begin(s->sinkCtx, name, nameLen, length) != 0)) {
        (void)wolfFDO_HashFinal(&s->hash, &h);
        ret = WOLFFDO_E_STORAGE;
    }
    s->open = (ret == WOLFFDO_SUCCESS);
    return ret;
}

WOLFFDO_DL_SHARED int wolfFDO_DlStreamWrite(WOLFFDO_DL_STREAM* s,
                                            const uint8_t* p, size_t n)
{
    if (n == 0u) {
        return WOLFFDO_SUCCESS;
    }
    if ((s->sink->write != NULL) && (s->sink->write(s->sinkCtx, p, n) != 0)) {
        return WOLFFDO_E_STORAGE;
    }
    s->written += (uint32_t)n;
    return wolfFDO_HashUpdate(&s->hash, p, n);
}

WOLFFDO_DL_SHARED int wolfFDO_DlStreamEnd(WOLFFDO_DL_STREAM* s,
                                          const uint8_t* expect, int* ok)
{
    WOLFFDO_HASH h;
    int ret;

    ret = wolfFDO_HashFinal(&s->hash, &h);
    s->open = 0;
    if ((ret != WOLFFDO_SUCCESS) ||
        ((expect != NULL) && (memcmp(h.val, expect, h.len) != 0))) {
        *ok = 0;
    }
    if ((s->sink->end != NULL) && (s->sink->end(s->sinkCtx, *ok) != 0) &&
        *ok) {
        *ok = 0;
        ret = WOLFFDO_E_STORAGE;
    }
    return ret;
}

WOLFFDO_DL_SHARED void wolfFDO_DlStreamAbort(WOLFFDO_DL_STREAM* s)
{
    WOLFFDO_HASH h;

    if (s->open) {
        (void)wolfFDO_HashFinal(&s->hash, &h);
        if (s->sink->end != NULL) {
            (void)s->sink->end(s->sinkCtx, 0);
        }
        s->open = 0;
    }
}
#endif

#ifndef WOLFFDO_NO_DOWNLOAD

#define DL_MODULE "fdo.download"

static void dl_reset(WOLFFDO_DOWNLOAD* dl)
{
    wolfFDO_DlStreamAbort(&dl->stream);
    dl->nameLen = 0u;
    dl->haveLength = 0;
    dl->length = 0u;
    dl->haveSha = 0;
    dl->stream.written = 0u;
}

static int dl_finish(WOLFFDO_DOWNLOAD* dl, WOLFFDO_TO2* to2)
{
    int ok;
    int ret;

    ok = (dl->stream.written == dl->length) && (dl->nameLen > 0u) &&
         dl->haveSha;
    ret = wolfFDO_DlStreamEnd(&dl->stream, dl->sha384, &ok);
    /* a sink that refuses the file is reported to the Owner as done -1 */
    if (ret == WOLFFDO_E_STORAGE) {
        ret = WOLFFDO_SUCCESS;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2QueueInt(to2, DL_MODULE ":done",
                                  ok ? (int64_t)dl->stream.written : -1);
    }
    dl_reset(dl);
    return ret;
}

static int dl_recv(void* ctx, WOLFFDO_TO2* to2, const char* msg, size_t msgLen,
                   const uint8_t* val, size_t valLen)
{
    WOLFFDO_DOWNLOAD* dl = (WOLFFDO_DOWNLOAD*)ctx;
    WOLFCOSE_CBOR_CTX dec;
    const uint8_t* p = NULL;
    size_t pLen = 0u;
    uint64_t v = 0u;
    int flag = 0;
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&dec, val, valLen));
    if (ret != WOLFFDO_SUCCESS) {
        /* unreachable: val is a decoded item */
    }
    else if (wolfFDO_StrIs(msg, msgLen, "active")) {
        ret = wolfFDO_CborDecodeBool(&dec, &flag);
        dl_reset(dl);
        if ((ret == WOLFFDO_SUCCESS) && flag) {
            ret = wolfFDO_To2QueueBool(to2, DL_MODULE ":active", 1);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "name")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&dec, &p, &pLen));
        if ((ret == WOLFFDO_SUCCESS) && (pLen >= sizeof(dl->name))) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            memcpy(dl->name, p, pLen);
            dl->name[pLen] = '\0';
            dl->nameLen = pLen;
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "length")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeUint(&dec, &v));
        if ((ret == WOLFFDO_SUCCESS) && (v > 0xFFFFFFFFu)) {
            ret = WOLFFDO_E_LIMIT;
        }
        if (ret == WOLFFDO_SUCCESS) {
            dl->length = (uint32_t)v;
            dl->haveLength = 1;
        }
        /* the length may follow the data */
        if ((ret == WOLFFDO_SUCCESS) && dl->stream.open &&
            (dl->stream.written >= dl->length)) {
            ret = dl_finish(dl, to2);
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "sha-384")) {
        ret = wolfFDO_CborDecodeFixedBstr(&dec, dl->sha384, sizeof(dl->sha384));
        if (ret == WOLFFDO_SUCCESS) {
            dl->haveSha = 1;
        }
    }
    else if (wolfFDO_StrIs(msg, msgLen, "data")) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeBstr(&dec, &p, &pLen));
        if ((ret == WOLFFDO_SUCCESS) && !dl->stream.open) {
            ret = wolfFDO_DlStreamBegin(&dl->stream, dl->name, dl->nameLen,
                                        dl->length, WOLFFDO_HASH_SHA384);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_DlStreamWrite(&dl->stream, p, pLen);
        }
        if ((ret == WOLFFDO_SUCCESS) && dl->haveLength &&
            (dl->stream.written >= dl->length)) {
            ret = dl_finish(dl, to2);
        }
    }
    else {
        /* unknown message to a supported module: parse and ignore */
    }
    return ret;
}

/* a file still open when TO2 ends is closed as failed */
static void dl_end(void* ctx)
{
    dl_reset((WOLFFDO_DOWNLOAD*)ctx);
}

int wolfFDO_DownloadInit(WOLFFDO_DOWNLOAD* dl, const WOLFFDO_DL_SINK* sink,
                         void* sinkCtx, WOLFFDO_MODULE* mod)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((dl != NULL) && (sink != NULL) && (mod != NULL)) {
        memset(dl, 0, sizeof(*dl));
        dl->stream.sink = sink;
        dl->stream.sinkCtx = sinkCtx;
        mod->name = DL_MODULE;
        mod->recv = dl_recv;
        mod->poll = NULL;
        mod->end = dl_end;
        mod->ctx = dl;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

#endif /* !WOLFFDO_NO_DOWNLOAD */
