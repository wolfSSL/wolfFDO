/* onboard.c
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

/* Full onboarding against go-fdo: TO1 at the rendezvous server, then TO2
 * at the Owner address from the rendezvous blob, with fdo.download writing
 * into a directory and the replacement credential stored on success.
 *   onboard <rv-host|-> <rv-port> <cred-base> [download-dir] [upload-dir]
 * A host of "-" takes the Rendezvous Server from the credential. fdo.upload
 * is offered only with an upload-dir, and serves the files directly in it.
 * fdo.wget fetches plain http URLs into the download-dir on a socket of its
 * own. fdo.command runs only the programs in cmdAllowed. */

#include <stdlib.h>
#include <string.h>
#ifdef WOLFFDO_HAVE_BMO
    #include <errno.h>
    #include <sys/stat.h>
#endif

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_file.h>
#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/cmd_posix.h>
#include <wolffdo/port/cmd_allow.h>
#include "common.h"

#ifndef WOLFFDO_NO_COMMAND
/* the only programs an Owner may run here (go-fdo -command-date sends date) */
static const char* const cmdAllowed[] = { "date", "echo" };
#endif

#ifdef WOLFFDO_HAVE_BMO
/* fdo.bmo, enabled with WOLFFDO_BMO=1: an image is taken when its type is in
 * the comma-separated WOLFFDO_BMO_TYPES (any type when unset), BIOS
 * parameters are printed and reported applied */
static int bmo_accept(void* ctx, const WOLFFDO_BMO_IMAGE* img)
{
    const char* types = getenv("WOLFFDO_BMO_TYPES");
    size_t n = strlen(img->type);
    const char* p;

    (void)ctx;
    printf("fdo.bmo offer: %s %s\n", img->type,
           img->artifact ? "(signed)" : "(channel)");
    if (types == NULL) {
        return 0;
    }
    for (p = types; *p != '\0'; p += (*p == ',') ? 1 : 0) {
        const char* e = strchr(p, ',');
        size_t len = (e != NULL) ? (size_t)(e - p) : strlen(p);
        if ((len == n) && (memcmp(p, img->type, n) == 0)) {
            return 0;
        }
        p += len;
    }
    return 1;
}

static int bmo_set(void* ctx, const uint8_t* params, size_t len, char* msg,
                   size_t msgSz)
{
    (void)ctx;
    (void)params;
    (void)msg;
    (void)msgSz;
    printf("fdo.bmo set: %u bytes of parameters\n", (unsigned)len);
    return 0;
}

static const WOLFFDO_BMO_CB bmoCb = { bmo_accept, bmo_set, NULL };
#endif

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
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE modules[5];
    unsigned int moduleCount = 0u;
#ifndef WOLFFDO_NO_DOWNLOAD
    WOLFFDO_DOWNLOAD dl;
#endif
#ifdef WOLFFDO_HAVE_BMO
    static WOLFFDO_BMO bmo;
    EX_FILE_SINK bmoSink;
    char bmoDir[256];
    const char* bmoEnv = getenv("WOLFFDO_BMO");
    int useBmo = (bmoEnv != NULL) && (strcmp(bmoEnv, "1") == 0);
#endif
#ifndef WOLFFDO_NO_COMMAND
    WOLFFDO_COMMAND cmd;
    WOLFFDO_CMD_POSIX cmdRunner;
    WOLFFDO_CMD_ALLOW cmdAllow;
#endif
#ifndef WOLFFDO_NO_UPLOAD
    WOLFFDO_UPLOAD ul;
    EX_FILE_SOURCE source;
#endif
#ifndef WOLFFDO_NO_WGET
    WOLFFDO_WGET wg;
    WOLFFDO_NET_POSIX wgNet;
    EX_FILE_SINK wgSink;
#endif
    EX_FILE_SINK sink;
    const char* rv = ex_host_arg((argc > 1) ? argv[1] : "127.0.0.1");
    uint16_t port = (uint16_t)((argc > 2) ? atoi(argv[2]) : 9998);
    const char* base = (argc > 3) ? argv[3] : "cred";
    int ret;

    memset(&sink, 0, sizeof(sink));
    sink.dir = (argc > 4) ? argv[4] : ".";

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
#ifndef WOLFFDO_NO_DOWNLOAD
    if (ret == 0) {
        ret = wolfFDO_DownloadInit(&dl, &exFileSink, &sink,
                                   &modules[moduleCount++]);
    }
#endif
#ifndef WOLFFDO_NO_UPLOAD
    if ((ret == 0) && (argc > 5)) {
        memset(&source, 0, sizeof(source));
        source.dir = argv[5];
        ret = wolfFDO_UploadInit(&ul, &exFileSource, &source,
                                 &modules[moduleCount++]);
    }
#endif
#ifndef WOLFFDO_NO_WGET
    if (ret == 0) {
        wolfFDO_NetPosixInit(&wgNet);
        memset(&wgSink, 0, sizeof(wgSink));
        wgSink.dir = sink.dir;
        ret = wolfFDO_WgetInit(&wg, &wolfFDO_NetPosix, &wgNet, &exFileSink,
                               &wgSink, &modules[moduleCount++]);
    }
#endif
#ifdef WOLFFDO_HAVE_BMO
    if ((ret == 0) && useBmo) {
        /* apart from fdo.download and fdo.wget, which keep only the last
         * path component, so neither can replace a delivered image */
        memset(&bmoSink, 0, sizeof(bmoSink));
        if ((snprintf(bmoDir, sizeof(bmoDir), "%s/bmo", sink.dir) >=
             (int)sizeof(bmoDir)) ||
            ((mkdir(bmoDir, 0700) != 0) && (errno != EEXIST))) {
            ret = -1;
        }
        bmoSink.dir = bmoDir;
        if (ret == 0) {
            ret = wolfFDO_BmoInit(&bmo, &bmoCb, NULL, &exFileSink, &bmoSink,
                                  &modules[moduleCount++]);
        }
    }
#endif
#ifndef WOLFFDO_NO_COMMAND
    if (ret == 0) {
        wolfFDO_CmdPosixInit(&cmdRunner);
        ret = wolfFDO_CmdAllowInit(&cmdAllow, &wolfFDO_CmdPosix, &cmdRunner,
                                   cmdAllowed,
                                   sizeof(cmdAllowed) / sizeof(cmdAllowed[0]));
    }
    if (ret == 0) {
        ret = wolfFDO_CommandInit(&cmd, &wolfFDO_CmdAllow, &cmdAllow,
                                  &modules[moduleCount++]);
    }
#endif
    if (ret == 0) {
        ex_devmod(&devmod, "wolffdo-example", "");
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
        cfg.kexSuite = ex_kex_from_env(WOLFFDO_KEX_ECDH256);
        cfg.cipher = WOLFFDO_CIPHER_A128GCM;
        cfg.allowCredReuse = 1;
        cfg.devmod = &devmod;
        cfg.modules = modules;
        cfg.moduleCount = moduleCount;
        cfg.delayMs = ex_delay_ms;
        cfg.retries = 2u;
        cfg.retryDelayMs = 2000u;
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
        ret = ex_report("TO2", wolfFDO_TO2(&ctx, NULL, 0u, 0), &ctx);
    }
    if (ret == 0) {
        printf("kex suite %d: %s\n", wolfFDO_GetKexSuite(&ctx),
               (wolfFDO_GetDisposition(&ctx) == WOLFFDO_DISP_RESALE)
                   ? "new credential stored" : "credential reuse");
        ex_print_cred(wolfFDO_GetCredential(&ctx));
    }
#ifdef WOLFFDO_HAVE_BMO
    if ((ret == 0) && useBmo) {
        const WOLFFDO_BMO_IMAGE* img = NULL;
        int res = wolfFDO_BmoResult(&bmo, &img);
        if ((res & WOLFFDO_BMO_IMAGE_READY) != 0) {
            printf("fdo.bmo image ready: %s (%s)\n", img->name, img->type);
        }
        if ((res & WOLFFDO_BMO_SET_APPLIED) != 0) {
            printf("fdo.bmo parameters applied\n");
        }
    }
#endif
    wolfFDO_Free(&ctx);
    ex_net_free(&net);
    wc_ecc_free(&devKey);
    wc_FreeRng(&rng);
    printf("%s (%d)\n", (ret == 0) ? "ONBOARD OK" : "ONBOARD FAILED", ret);
    return (ret == 0) ? 0 : 1;
}
