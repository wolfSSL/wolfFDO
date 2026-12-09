/* fuzz_svcinfo.c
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

/* libFuzzer harness for the Owner ServiceInfo path: the input is a
 * selector byte and a ServiceInfo array of [key, bstr value] items handed
 * to a module the way the TO2 loop does: fdo.download with a sink that
 * only counts, fdo.command with a runner that finishes at once, or
 * fdo.bmo into the same sink, its peer an Owner or a delegate. */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <wolffdo/wolffdo.h>

typedef struct {
    size_t   bytes;
    int      begun;
    int      ended;
} COUNT_SINK;

static int cs_begin(void* ctx, const char* name, size_t nameLen,
                    uint32_t length)
{
    COUNT_SINK* c = (COUNT_SINK*)ctx;
    (void)name; (void)nameLen; (void)length;
    c->begun++;
    return 0;
}

static int cs_write(void* ctx, const uint8_t* data, size_t len)
{
    COUNT_SINK* c = (COUNT_SINK*)ctx;
    (void)data;
    c->bytes += len;
    return 0;
}

static int cs_end(void* ctx, int ok)
{
    COUNT_SINK* c = (COUNT_SINK*)ctx;
    (void)ok;
    c->ended++;
    return 0;
}

static const WOLFFDO_DL_SINK countSink = { cs_begin, cs_write, cs_end };

static int cmd_start(void* ctx, const char* const* argv)
{
    (void)ctx; (void)argv;
    return 0;
}

static int cmd_poll(void* ctx, uint8_t* out, size_t outSz, size_t* outLen,
                    uint8_t* err, size_t errSz, size_t* errLen, int* exitCode,
                    int* done)
{
    (void)ctx; (void)out; (void)outSz; (void)err; (void)errSz;
    *outLen = 0u;
    *errLen = 0u;
    *exitCode = 0;
    *done = 1;
    return 0;
}

static int cmd_stop(void* ctx)
{
    (void)ctx;
    return 0;
}

static const WOLFFDO_CMD_RUNNER cmdRunner = { cmd_start, cmd_poll, cmd_stop };

#ifdef WOLFFDO_HAVE_BMO
static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    (void)ctx;
    return (img->type[0] == 'x') ? 1 : 0;
}

static int bmo_set(void* ctx, const uint8_t* params, size_t len, char* msg,
                   size_t msgSz)
{
    (void)ctx; (void)params; (void)msg; (void)msgSz;
    return (int)(len % 3u);
}

static int bmo_now(void* ctx, uint64_t* sec)
{
    (void)ctx;
    *sec = 1900000000u;
    return 0;
}

static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, bmo_set, bmo_now };
#endif

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static WOLFFDO_TO2 to2;
    static WOLFFDO_COMMAND cmd;
#ifdef WOLFFDO_HAVE_BMO
    static WOLFFDO_BMO bmo;
    static WOLFFDO_CRED cred;
#endif
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_MODULE mod;
    COUNT_SINK sink;
    int ret;
    WOLFCOSE_CBOR_CTX ctx;
    WOLFCOSE_CBOR_CTX kv;
    size_t count = 0u;
    size_t i;
    const uint8_t* key = NULL;
    size_t keyLen = 0u;
    const uint8_t* sep;
    size_t nameLen;

    if (size < 1u) {
        return 0;
    }
    memset(&to2, 0, sizeof(to2));
    memset(&sink, 0, sizeof(sink));
#ifdef WOLFFDO_HAVE_BMO
    if (data[0] & 0x02u) {
        to2.cred = &cred;
        to2.delegated = (data[0] & 0x04u) ? 1 : 0;
        to2.delegatePerms = (data[0] & 0x08u) ? WOLFFDO_DLG_PROVISION : 0u;
        ret = wolfFDO_BmoInit(&bmo, &bmoCb, NULL, &countSink, &sink, &mod);
        if ((ret == WOLFFDO_SUCCESS) && (data[0] & 0x10u)) {
            wolfFDO_BmoSetStrict(&bmo, 1);
        }
    }
    else
#endif
    if (data[0] & 0x01u) {
        ret = wolfFDO_CommandInit(&cmd, &cmdRunner, NULL, &mod);
    }
    else {
        ret = wolfFDO_DownloadInit(&dl, &countSink, &sink, &mod);
    }
    if (ret != WOLFFDO_SUCCESS) {
        return 0;
    }
    data++;
    size--;
    if (wc_CBOR_DecoderInit(&ctx, data, size) != WOLFCOSE_SUCCESS) {
        return 0;
    }
    if (wc_CBOR_DecodeArrayStart(&ctx, &count) != WOLFCOSE_SUCCESS) {
        return 0;
    }
    for (i = 0u; (i < count) && (i < 64u); i++) {
        if (wolfFDO_CborExpectArray(&ctx, 2u) != WOLFFDO_SUCCESS) {
            break;
        }
        if (wc_CBOR_DecodeTstr(&ctx, &key, &keyLen) != WOLFCOSE_SUCCESS) {
            break;
        }
        if (wolfFDO_CborOpenBstr(&ctx, &kv) != WOLFFDO_SUCCESS) {
            break;
        }
        sep = (const uint8_t*)memchr(key, ':', keyLen);
        if (sep == NULL) {
            continue;
        }
        nameLen = (size_t)(sep - key);
        if ((nameLen == strlen(mod.name)) &&
            (memcmp(mod.name, key, nameLen) == 0)) {
            if (mod.recv(mod.ctx, &to2, (const char*)sep + 1,
                         keyLen - nameLen - 1u, kv.cbuf, kv.bufSz) != 0) {
                break;
            }
        }
        else {
            /* the unknown-module reply path */
            (void)wolfFDO_To2QueueKv(&to2, "other:active", (const uint8_t*)"\xf4",
                                     1u);
        }
    }
    if (mod.end != NULL) {
        mod.end(mod.ctx);
    }
    return 0;
}
