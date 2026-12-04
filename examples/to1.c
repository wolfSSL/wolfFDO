/* to1.c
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

/* Transfer Ownership 1 against a go-fdo rendezvous server:
 *   to1 <host|-> <port> <cred-base>
 * Loads the credential and device key written by the di example, runs TO1,
 * prints the Owner addresses from the rendezvous blob and stores the blob
 * as <cred-base>.to1d. A host of "-" takes the Rendezvous Server from the
 * credential. */

#include <stdlib.h>
#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_file.h>
#include <wolffdo/port/key_sw.h>
#include "common.h"

static int save_blob(const uint8_t* blob, size_t len, const char* base)
{
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    FILE* fp;
    int ret = -1;

    if (snprintf(path, sizeof(path), "%s.to1d", base) < (int)sizeof(path)) {
        fp = fopen(path, "wb");
        if (fp != NULL) {
            ret = (fwrite(blob, 1u, len, fp) == len) ? 0 : -1;
            fclose(fp);
        }
    }
    return ret;
}

int main(int argc, char** argv)
{
    static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
    static WOLFFDO_CTX ctx;
    WC_RNG rng;
    ecc_key devKey;
    EX_NET net;
    WOLFFDO_CRED_FILE credFile;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_CONFIG cfg;
    WOLFFDO_TO1D blob;
    char host[WOLFFDO_MAX_HOST_SZ];
    const char* rv = ex_host_arg((argc > 1) ? argv[1] : "127.0.0.1");
    uint16_t port = (uint16_t)((argc > 2) ? atoi(argv[2]) : 9998);
    const char* base = (argc > 3) ? argv[3] : "cred";
    size_t i;
    int ret;

    ex_log_from_env();
    ret = wc_InitRng(&rng);
    if (ret == 0) {
        ret = wc_ecc_init(&devKey);
    }
    if (ret == 0) {
        ret = ex_load_key(&devKey, base);
    }
    if (ret == 0) {
        ret = ex_net_init(&net);
    }
    if (ret == 0) {
        ret = wolfFDO_KeySwInit(&keySw, &rng, &devKey);
    }
    if (ret == 0) {
        ret = wolfFDO_CredFileInit(&credFile, base);
    }
    if (ret == 0) {
        memset(&cfg, 0, sizeof(cfg));
        cfg.net = net.cb;
        cfg.netCtx = net.ctx;
        cfg.key = &wolfFDO_KeySw;
        cfg.keyCtx = &keySw;
        cfg.cred = &wolfFDO_CredFile;
        cfg.credCtx = &credFile;
        cfg.rng = &rng;
        cfg.buf = buf;
        cfg.bufSz = sizeof(buf);
        cfg.capFlags = exCapFlags;
        cfg.capFlagsLen = sizeof(exCapFlags);
        cfg.sgType = WOLFFDO_SG_TYPE;
        cfg.hmacType = WOLFFDO_HMAC_TYPE;
        ret = wolfFDO_Init(&ctx, &cfg);
    }
    if ((ret == 0) && (wolfFDO_GetCredential(&ctx) == NULL)) {
        printf("no credential at %s.a/.b; run di first\n", base);
        ret = WOLFFDO_E_NOT_FOUND;
    }
    if (ret == 0) {
        ret = ex_report("TO1", wolfFDO_TO1(&ctx, rv, port, net.explicitTls), &ctx);
    }
    if (ret == 0) {
        ret = wolfFDO_To1dDecode(ctx.to1d, ctx.to1dLen, &blob);
    }
    if (ret == 0) {
        printf("%u byte to1d, %u owner address(es)%s\n",
               (unsigned)ctx.to1dLen, (unsigned)blob.count,
               blob.haveDelegate ? ", delegate" : "");
        for (i = 0u; i < blob.count; i++) {
            if (wolfFDO_RvTo2AddrHost(&blob.addr[i], host, sizeof(host)) != 0) {
                strcpy(host, "?");
            }
            printf("  [%u] %s:%u protocol %u\n", (unsigned)i, host,
                   (unsigned)blob.addr[i].port,
                   (unsigned)blob.addr[i].protocol);
        }
        ret = save_blob(ctx.to1d, ctx.to1dLen, base);
    }
    wolfFDO_Free(&ctx);
    ex_net_free(&net);
    wc_ecc_free(&devKey);
    wc_FreeRng(&rng);
    return (ret == 0) ? 0 : 1;
}
