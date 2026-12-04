/* di.c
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

/* Device Initialize against a go-fdo manufacturing server:
 *   di <host> <port> <cred-base> [device-info] [owner-key-type]
 * Generates a P-256 device key, sends a CSR inside DeviceMfgInfo, runs DI
 * and stores the credential as <cred-base>.a/.b and the device key as
 * <cred-base>.key. The owner key type (pkType: 10 SECP256R1 default, 11
 * SECP384R1, 1 RSA2048RESTR, 5 RSAPKCS, 6 RSAPSS) asks the manufacturer
 * for that kind of ownership voucher. */

#include <stdlib.h>
#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_file.h>
#include <wolffdo/port/key_sw.h>
#include "common.h"

int main(int argc, char** argv)
{
    static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
    static WOLFFDO_CTX ctx;
    uint8_t csr[512];
    uint8_t mfg[640];
    size_t csrLen = 0u;
    size_t mfgLen = 0u;
    WC_RNG rng;
    ecc_key devKey;
    EX_NET net;
    WOLFFDO_CRED_FILE credFile;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_CONFIG cfg;
    const char* host = (argc > 1) ? argv[1] : "127.0.0.1";
    uint16_t port = (uint16_t)((argc > 2) ? atoi(argv[2]) : 9998);
    const char* base = (argc > 3) ? argv[3] : "cred";
    const char* devInfo = (argc > 4) ? argv[4] : "wolffdo";
    uint64_t pkType = (argc > 5) ? (uint64_t)atoi(argv[5])
                                 : WOLFFDO_PK_SECP256R1;
    int ret;

    ex_log_from_env();
    ret = wc_InitRng(&rng);
    if (ret == 0) {
        ret = wc_ecc_init(&devKey);
    }
    if (ret == 0) {
        ret = wc_ecc_make_key_ex(&rng, WOLFFDO_ECC_KEY_SZ, &devKey,
                                 WOLFFDO_ECC_CURVE);
    }
    if (ret == 0) {
        ret = ex_make_csr(&devKey, &rng, csr, sizeof(csr), &csrLen);
    }
    if (ret == 0) {
        ret = ex_mfg_info(pkType, "0001", devInfo, csr, csrLen, mfg,
                          sizeof(mfg), &mfgLen);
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
        /* FDO_PROTVER=101 asks for an FDO 1.1 credential */
        if (getenv("FDO_PROTVER") != NULL) {
            cfg.protVer = (uint16_t)atoi(getenv("FDO_PROTVER"));
        }
        ret = wolfFDO_Init(&ctx, &cfg);
    }
    if (ret == 0) {
        ret = ex_report("DI", wolfFDO_DI(&ctx, host, port, net.explicitTls, mfg, mfgLen),
                        &ctx);
    }
    if (ret == 0) {
        ex_print_cred(wolfFDO_GetCredential(&ctx));
        ret = ex_save_key(&devKey, base);
    }
    wolfFDO_Free(&ctx);
    ex_net_free(&net);
    wc_ecc_free(&devKey);
    wc_FreeRng(&rng);
    return (ret == 0) ? 0 : 1;
}
