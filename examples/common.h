/* common.h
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

/* Helpers shared by the examples: key files, the manufacturer info item,
 * a file sink for fdo.download and result reporting. */

#ifndef WOLFFDO_EXAMPLES_COMMON_H
#define WOLFFDO_EXAMPLES_COMMON_H

#include <stdio.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_posix.h>
#include <wolffdo/port/net_tls.h>

/* CapabilityFlags byte 0: FDO 2.0 supported (bit 2) */
extern const uint8_t exCapFlags[1];

/* fdo.download into <dir>/<file name sent by the Owner> */
typedef struct EX_FILE_SINK {
    const char* dir;
    FILE*       fp;
} EX_FILE_SINK;

extern const WOLFFDO_DL_SINK exFileSink;

/* fdo.upload source: files directly in dir, by plain name only */
typedef struct EX_FILE_SOURCE {
    const char* dir;
    FILE*       fp;
} EX_FILE_SOURCE;

extern const WOLFFDO_UL_SOURCE exFileSource;

/* <base>.key holds the DER device key written by the di example */
int ex_load_key(ecc_key* key, const char* base);
int ex_save_key(ecc_key* key, const char* base);

/* PKCS#10 request for the device key, signed in software */
int ex_make_csr(ecc_key* key, WC_RNG* rng, uint8_t* der, size_t derSz,
                size_t* derLen);

/* go-fdo DeviceMfgInfo = [pkType, pkEnc, serialNo, modelNo, CSR] */
int ex_mfg_info(uint64_t pkType, const char* serial, const char* model,
                const uint8_t* csr, size_t csrLen, uint8_t* out, size_t outSz,
                size_t* outLen);

/* devmod for this host with the given device name and version suffix */
void ex_devmod(WOLFFDO_DEVMOD* d, const char* device, const char* suffix);

/* FDO_KEX=mlkem768|ecdh256mlkem768|ecdh384 overrides the suite */
int ex_kex_from_env(int preferred);

/* Print "<stage> OK" or the failure, with the server's ErrorMessage after
 * WOLFFDO_E_PEER. Returns ret. */
int ex_report(const char* stage, int ret, const WOLFFDO_CTX* ctx);

void ex_print_cred(const WOLFFDO_CRED* cred);

/* Rendezvous Server argument: "-" means take it from the credential */
const char* ex_host_arg(const char* arg);

/* Waits: the delay callback for the configuration, sleeping the thread. */
int ex_delay_ms(void* ctx, uint32_t ms);

/* FDO_DEBUG=1 routes the library's debug log (WOLFFDO_DEBUG builds) to
 * stderr. */
void ex_log_from_env(void);

/* The transport: TLS with wolfSSL when WOLFFDO_TLS_PIN (hex SHA-256 of the
 * server certificate), WOLFFDO_TLS_CA (PEM file) or WOLFFDO_TLS_INSECURE is
 * set in the environment, plain sockets otherwise. WOLFFDO_TLS=1 asks for
 * TLS on a host given on the command line. */
typedef struct EX_NET {
    WOLFFDO_NET_POSIX    posix;
    WOLFFDO_NET_TLS      tls;
    const WOLFFDO_NET_CB* cb;
    void*                ctx;
    int                  useTls;
    int                  explicitTls;
    uint8_t              ca[8192];
} EX_NET;

int  ex_net_init(EX_NET* n);
void ex_net_free(EX_NET* n);

#endif /* WOLFFDO_EXAMPLES_COMMON_H */
