/* onboard_wolfboot.c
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

/* Onboarding with firmware deployment: TO1 at the rendezvous server, TO2
 * at the Owner from the rendezvous blob, and fdo.download staged in the
 * wolfBoot update partition through the HAL flash API with the update
 * requested on completion. Linked against a wolfBoot build (the simulator
 * here, where the flash is ./internal_flash.dd in the current directory).
 *   onboard_wolfboot <rv-host|-> <rv-port> <cred-base>
 * A host of "-" takes the Rendezvous Server from the credential. */

#include <stdlib.h>
#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_file.h>
#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/sink_wolfboot.h>
#include <hal.h>
#include <wolfboot/wolfboot.h>
#include "common.h"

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
    WOLFFDO_MODULE modules[1];
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_SINK_WOLFBOOT sink;
    const char* rv = ex_host_arg((argc > 1) ? argv[1] : "127.0.0.1");
    uint16_t port = (uint16_t)((argc > 2) ? atoi(argv[2]) : 9998);
    const char* base = (argc > 3) ? argv[3] : "cred";
    int ret;

    hal_init();
    printf("wolfBoot update partition at 0x%lx, %lu bytes, running version %u\n",
           (unsigned long)WOLFBOOT_PARTITION_UPDATE_ADDRESS,
#ifdef WOLFBOOT_PARTITION_UPDATE_SIZE
           (unsigned long)WOLFBOOT_PARTITION_UPDATE_SIZE,
#else
           (unsigned long)WOLFBOOT_PARTITION_SIZE,
#endif
           (unsigned)wolfBoot_current_firmware_version());
    ret = wolfFDO_SinkWolfBootInit(&sink);
    if (ret == 0) {
        ex_log_from_env();
        ret = wc_InitRng(&rng);
    }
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
        ret = wolfFDO_DownloadInit(&dl, &wolfFDO_SinkWolfBoot, &sink,
                                   &modules[0]);
    }
    if (ret == 0) {
        ex_devmod(&devmod, "wolffdo-wolfboot", " wolfBoot");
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
        cfg.kexSuite = WOLFFDO_KEX_ECDH256;
        cfg.cipher = WOLFFDO_CIPHER_A128GCM;
        cfg.allowCredReuse = 1;
        cfg.devmod = &devmod;
        cfg.modules = modules;
        cfg.moduleCount = 1u;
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
        printf("%s\n", (wolfFDO_GetDisposition(&ctx) == WOLFFDO_DISP_RESALE)
                           ? "new credential stored" : "credential reuse");
        if (sink.triggered) {
            printf("firmware staged: %lu bytes in the update partition, "
                   "update requested; version %u is installed on the next "
                   "boot\n", (unsigned long)sink.written,
                   (unsigned)wolfBoot_update_firmware_version());
        }
        else {
            printf("no firmware was deployed in this session\n");
        }
    }
    wolfFDO_Free(&ctx);
    ex_net_free(&net);
    wc_ecc_free(&devKey);
    wc_FreeRng(&rng);
    printf("%s (%d)\n", (ret == 0) ? "ONBOARD OK" : "ONBOARD FAILED", ret);
    return (ret == 0) ? 0 : 1;
}
