/* fdo_to2_svcinfo.c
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

/* ServiceInfo exchange: the devmod items and module replies queued by the
 * Device, the Owner's items dispatched to their modules. */

#include <string.h>
#include "fdo_to2_internal.h"

/* [key, bstr .cbor <value>] appended to the queue: the value is encoded
 * between queue_begin and queue_end, which fixes up the bstr length. */
static int queue_begin(WOLFFDO_TO2* t, const char* key,
                       WOLFCOSE_CBOR_CTX* ctx, size_t* mark)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((t != NULL) && (key != NULL)) {
        ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(ctx, t->out + t->outLen,
                                                  sizeof(t->out) - t->outLen));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(ctx, 2u));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(ctx, (const uint8_t*)key,
                                                     strlen(key)));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborWrapBegin(ctx, mark);
        }
    }
    return ret;
}

static int queue_end(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* ctx, size_t mark,
                     int ret)
{
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapEnd(ctx, mark);
    }
    if (ret == WOLFFDO_SUCCESS) {
        t->outLen += ctx->idx;
        t->outCount++;
    }
    else if (ret != WOLFFDO_E_INVALID_ARG) {
        ret = WOLFFDO_E_LIMIT;
    }
    return ret;
}

int wolfFDO_To2QueueKv(WOLFFDO_TO2* t, const char* key, const uint8_t* val,
                       size_t valLen)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    int ret;

    ret = (val != NULL) ? queue_begin(t, key, &ctx, &mark)
                        : WOLFFDO_E_INVALID_ARG;
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborEncodeRaw(&ctx, val, valLen);
    }
    return queue_end(t, &ctx, mark, ret);
}

int wolfFDO_To2QueueBool(WOLFFDO_TO2* t, const char* key, int value)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    int ret;

    ret = queue_begin(t, key, &ctx, &mark);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(value ? wc_CBOR_EncodeTrue(&ctx)
                                    : wc_CBOR_EncodeFalse(&ctx));
    }
    return queue_end(t, &ctx, mark, ret);
}

int wolfFDO_To2QueueInt(WOLFFDO_TO2* t, const char* key, int64_t value)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    int ret;

    ret = queue_begin(t, key, &ctx, &mark);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeInt(&ctx, value));
    }
    return queue_end(t, &ctx, mark, ret);
}

int wolfFDO_To2QueueBstr(WOLFFDO_TO2* t, const char* key, const uint8_t* data,
                         size_t len)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    int ret;

    ret = ((data != NULL) || (len == 0u)) ? queue_begin(t, key, &ctx, &mark)
                                          : WOLFFDO_E_INVALID_ARG;
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeBstr(&ctx, data, len));
    }
    return queue_end(t, &ctx, mark, ret);
}

/* The longest byte string a [key, bstr .cbor bstr] item can carry and
 * still go out whole in one message from an empty queue: within the queue
 * and the Owner's maxDeviceServiceInfoSz. 11 covers the array head, the key
 * head, the 5 bytes the value wrap reserves while it is encoded and the
 * byte string head. */
size_t wolfFDO_To2BstrRoom(const WOLFFDO_TO2* t, size_t keyLen)
{
    size_t room = sizeof(t->out) - t->outLen;
    size_t budget = t->maxDevSvcInfoSz - TO2_SVCINFO_OVERHEAD;

    if (budget < room) {
        room = budget;
    }
    return (room > (keyLen + 11u)) ? (room - keyLen - 11u) : 0u;
}

int wolfFDO_To2QueueTstr(WOLFFDO_TO2* t, const char* key, const char* s)
{
    WOLFCOSE_CBOR_CTX ctx;
    size_t mark = 0u;
    int ret;

    ret = (s != NULL) ? queue_begin(t, key, &ctx, &mark)
                      : WOLFFDO_E_INVALID_ARG;
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(&ctx, (const uint8_t*)s,
                                                 strlen(s)));
    }
    return queue_end(t, &ctx, mark, ret);
}

/* ----- devmod, written straight into the message ----- */

/* [key, bstr .cbor <value>] into the message encoder */
static int kv_begin(WOLFCOSE_CBOR_CTX* msg, const char* key, size_t* mark)
{
    int ret;

    ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(msg, 2u));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(msg, (const uint8_t*)key,
                                                 strlen(key)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapBegin(msg, mark);
    }
    return ret;
}

/* devmod strings are bounded like DeviceInfo */
static int kv_tstr(WOLFCOSE_CBOR_CTX* msg, const char* key, const char* s)
{
    int ret;
    size_t mark = 0u;

    if (strlen(s) > WOLFFDO_MAX_DEVINFO_SZ) {
        return WOLFFDO_E_LIMIT;
    }
    ret = kv_begin(msg, key, &mark);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(msg, (const uint8_t*)s,
                                                 strlen(s)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapEnd(msg, mark);
    }
    return ret;
}

/* devmod:modules = [first index, count, names...] */
static int kv_modules(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* msg)
{
    size_t n = 1u + t->cfg->moduleCount;
    size_t mark = 0u;
    size_t i;
    int ret;

    ret = kv_begin(msg, "devmod:modules", &mark);
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(msg, 2u + n));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(msg, 0u));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(msg, n));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(msg, (const uint8_t*)"devmod",
                                                 6u));
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < t->cfg->moduleCount);
         i++) {
        const char* name = t->cfg->modules[i].name;
        ret = wolfFDO_CborErr(wc_CBOR_EncodeTstr(msg, (const uint8_t*)name,
                                                 strlen(name)));
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborWrapEnd(msg, mark);
    }
    return ret;
}

/* The devmod items required in the first TO2.DeviceSvcInfo20, in their
 * order; emitted says whether item i produced anything (sn is optional). */
#define DEVMOD_ITEMS 10u
static int devmod_item(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* msg, unsigned i,
                       int* emitted)
{
    const WOLFFDO_DEVMOD* d = t->cfg->devmod;
    size_t mark = 0u;
    int ret = WOLFFDO_SUCCESS;

    *emitted = 1;
    switch (i) {
        case 0u:
            ret = kv_begin(msg, "devmod:active", &mark);
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_CborErr(wc_CBOR_EncodeTrue(msg));
            }
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_CborWrapEnd(msg, mark);
            }
            break;
        case 1u:
            ret = kv_tstr(msg, "devmod:os", d->os);
            break;
        case 2u:
            ret = kv_tstr(msg, "devmod:arch", d->arch);
            break;
        case 3u:
            ret = kv_tstr(msg, "devmod:version", d->version);
            break;
        case 4u:
            ret = kv_tstr(msg, "devmod:device", d->device);
            break;
        case 5u:
            if (d->sn != NULL) {
                ret = kv_tstr(msg, "devmod:sn", d->sn);
            }
            else {
                *emitted = 0;
            }
            break;
        case 6u:
            ret = kv_tstr(msg, "devmod:sep", d->sep);
            break;
        case 7u:
            ret = kv_tstr(msg, "devmod:bin", d->bin);
            break;
        case 8u:
            ret = kv_begin(msg, "devmod:nummodules", &mark);
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_CborErr(wc_CBOR_EncodeUint(msg,
                                          1u + t->cfg->moduleCount));
            }
            if (ret == WOLFFDO_SUCCESS) {
                ret = wolfFDO_CborWrapEnd(msg, mark);
            }
            break;
        default:
            ret = kv_modules(t, msg);
            break;
    }
    return ret;
}

/* As many of the remaining devmod items as fit: an item that does not is
 * undone and resumed next round. */
static int emit_devmod(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* msg, size_t base,
                       size_t budget, size_t* count)
{
    int ret = WOLFFDO_SUCCESS;
    size_t start;
    int emitted = 0;

    while ((ret == WOLFFDO_SUCCESS) && (t->devmodIdx < DEVMOD_ITEMS)) {
        start = msg->idx;
        ret = devmod_item(t, msg, t->devmodIdx, &emitted);
        if ((ret == WOLFFDO_SUCCESS) && ((msg->idx - base) > budget)) {
            msg->idx = start;
            if (*count == 0u) {
                /* a single item larger than the Owner accepts */
                ret = WOLFFDO_E_LIMIT;
            }
            break;
        }
        if (ret == WOLFFDO_SUCCESS) {
            *count += (size_t)emitted;
            t->devmodIdx++;
        }
    }
    return ret;
}

/* Move as many whole queued items as fit in what is left of the budget
 * into the message encoder. */
static int drain_queue(WOLFFDO_TO2* t, WOLFCOSE_CBOR_CTX* msg, size_t base,
                       size_t budget, size_t* count)
{
    int ret;
    WOLFCOSE_CBOR_CTX q;
    const uint8_t* item = NULL;
    size_t itemLen = 0u;
    size_t used = 0u;
    size_t n = 0u;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&q, t->out, t->outLen));
    while ((ret == WOLFFDO_SUCCESS) && (n < t->outCount)) {
        ret = wolfFDO_CborErr(wc_CBOR_SkipItem(&q, &item, &itemLen));
        if (ret != WOLFFDO_SUCCESS) {
            break;
        }
        if ((msg->idx - base + used + itemLen) > budget) {
            if ((*count + n) == 0u) {
                ret = WOLFFDO_E_LIMIT;
            }
            break;
        }
        used += itemLen;
        n++;
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborEncodeRaw(msg, t->out, used);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memmove(t->out, t->out + used, t->outLen - used);
        t->outLen -= used;
        t->outCount -= n;
        *count += n;
    }
    return ret;
}

/* Hand one Owner ServiceInfoKV to its module; an unknown module's
 * activation is answered with false. */
static int dispatch_kv(WOLFFDO_TO2* t, const uint8_t* key, size_t keyLen,
                       const uint8_t* val, size_t valLen)
{
    static const uint8_t cborFalse[1] = { 0xF4 };
    const WOLFFDO_MODULE* mod = NULL;
    const uint8_t* sep;
    size_t nameLen;
    size_t i;
    char reply[64];
    int ret = WOLFFDO_SUCCESS;

    sep = (const uint8_t*)memchr(key, ':', keyLen);
    if (sep == NULL) {
        ret = WOLFFDO_E_PROTOCOL;
    }
    else {
        nameLen = (size_t)(sep - key);
        for (i = 0u; i < t->cfg->moduleCount; i++) {
            const char* name = t->cfg->modules[i].name;
            if ((strlen(name) == nameLen) &&
                (memcmp(name, key, nameLen) == 0)) {
                mod = &t->cfg->modules[i];
                break;
            }
        }
        if (mod != NULL) {
            ret = wolfFDO_ModuleErr(mod->recv(mod->ctx, t, (const char*)sep + 1,
                                              keyLen - nameLen - 1u, val,
                                              valLen));
        }
        else if ((keyLen - nameLen - 1u == 6u) &&
                 (memcmp(sep + 1, "active", 6u) == 0) &&
                 (nameLen < (sizeof(reply) - 8u))) {
            memcpy(reply, key, nameLen);
            memcpy(reply + nameLen, ":active", 8u);
            ret = wolfFDO_To2QueueKv(t, reply, cborFalse, sizeof(cborFalse));
        }
    }
    return ret;
}

/* TO2.DeviceSvcInfo20 = [ReplacementHMacOrNull, IsMoreServiceInfo,
 * ServiceInfo]; after an Owner IsMoreServiceInfo the message must be empty
 * so the Owner can continue. The devmod items go first, then the queued
 * module replies; IsMore is decided once they are in and written back in
 * place. */
static int build_device_svcinfo(WOLFFDO_TO2* t, int ownerMore, int busy,
                                size_t* plainLen, int* sent)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX probe;
    size_t mark = 0u;
    size_t base = 0u;
    size_t count = 0u;
    size_t budget = t->maxDevSvcInfoSz - TO2_SVCINFO_OVERHEAD;

    ret = wolfFDO_CborErr(wc_CBOR_EncoderInit(&ctx, t->buf + t->half, t->half));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx,
                                  t->proto->devSvcInfoArity));
    }
    /* FDO 1.1 has no ReplacementHMac slot here */
    if ((ret == WOLFFDO_SUCCESS) && (t->proto->devSvcInfoArity == 3u)) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeNull(&ctx));
    }
    if ((ret == WOLFFDO_SUCCESS) && ownerMore) {
        ret = wolfFDO_CborErr(wc_CBOR_EncodeFalse(&ctx));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_EncodeArrayStart(&ctx, 0u));
        }
    }
    else if (ret == WOLFFDO_SUCCESS) {
        probe = ctx;
        ret = wolfFDO_CborErr(wc_CBOR_EncodeFalse(&probe));
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborArrayBegin(&probe, &mark);
            base = probe.idx;
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = emit_devmod(t, &probe, base, budget, &count);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = drain_queue(t, &probe, base, budget, &count);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborArrayEnd(&probe, mark, count);
        }
        if (ret == WOLFFDO_SUCCESS) {
            /* what is left, or a module still at work, holds the exchange
             * open */
            t->buf[t->half + ctx.idx] = ((t->devmodIdx < DEVMOD_ITEMS) ||
                                         (t->outCount > 0u) || busy)
                                            ? 0xF5u : 0xF4u;
            ctx.idx = probe.idx;
        }
    }
    if (ret == WOLFFDO_SUCCESS) {
        *plainLen = ctx.idx;
        *sent = (count > 0u);
    }
    return ret;
}

/* Every module with work in progress gets a turn before the round. */
static int poll_modules(WOLFFDO_TO2* t, int* busy)
{
    const WOLFFDO_MODULE* mod;
    size_t i;
    int b;
    int ret = WOLFFDO_SUCCESS;

    *busy = 0;
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < t->cfg->moduleCount);
         i++) {
        mod = &t->cfg->modules[i];
        if (mod->poll != NULL) {
            b = 0;
            ret = wolfFDO_ModuleErr(mod->poll(mod->ctx, t, &b));
            *busy |= b;
        }
    }
    return ret;
}

/* TO2.OwnerSvcInfo20 = [IsMoreServiceInfo, IsDone, ServiceInfo] */
static int parse_owner_svcinfo(WOLFFDO_TO2* t, size_t respLen, int* ownerMore,
                               int* done, int* received)
{
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX kv;
    const uint8_t* key = NULL;
    size_t keyLen = 0u;
    size_t count = 0u;
    size_t i;

    ret = wolfFDO_CborErr(wc_CBOR_DecoderInit(&ctx, t->buf + t->half, respLen));
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborExpectArray(&ctx, 3u);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeBool(&ctx, ownerMore);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborDecodeBool(&ctx, done);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_CborErr(wc_CBOR_DecodeArrayStart(&ctx, &count));
        *received = (count > 0u);
    }
    for (i = 0u; (ret == WOLFFDO_SUCCESS) && (i < count); i++) {
        ret = wolfFDO_CborExpectArray(&ctx, 2u);
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborErr(wc_CBOR_DecodeTstr(&ctx, &key, &keyLen));
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_CborOpenBstr(&ctx, &kv);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = dispatch_kv(t, key, keyLen, kv.cbuf, kv.bufSz);
        }
    }
    return ret;
}

int wolfFDO_To2SvcInfo(WOLFFDO_TO2* t)
{
    int ret;
    size_t plainLen = 0u;
    size_t respLen = 0u;
    int ownerMore = 0;
    int done = 0;
    int busy = 0;
    int sent = 0;
    int received = 0;
    unsigned rounds = 0u;
    uint32_t idleMs = (t->cfg->idleMs > 0u) ? t->cfg->idleMs
                                               : WOLFFDO_SVCINFO_IDLE_MS;

    t->devmodIdx = 0u;
    ret = WOLFFDO_SUCCESS;
    while ((ret == WOLFFDO_SUCCESS) && !done) {
        ret = poll_modules(t, &busy);
        if (ret == WOLFFDO_SUCCESS) {
            ret = build_device_svcinfo(t, ownerMore, busy, &plainLen, &sent);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_To2PostEnc(t, t->proto->msgDevSvcInfo, plainLen,
                                     t->proto->msgOwnerSvcInfo, &respLen);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = parse_owner_svcinfo(t, respLen, &ownerMore, &done, &received);
        }
        if ((ret == WOLFFDO_SUCCESS) &&
            (++rounds > WOLFFDO_MAX_SVCINFO_ROUNDS)) {
            ret = WOLFFDO_E_PROTOCOL;
        }
        /* a round that carried nothing is a wait for the Owner or for a
         * module: do not hammer the server */
        if ((ret == WOLFFDO_SUCCESS) && !done && !sent && !received &&
            !ownerMore && (t->cfg->delayMs != NULL)) {
            (void)t->cfg->delayMs(t->cfg->delayCtx, idleMs);
        }
    }
    return ret;
}
