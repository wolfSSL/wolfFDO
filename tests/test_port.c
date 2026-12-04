/* test_port.c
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

/* The ports against their contracts: the file and flash credential
 * stores through wolfFDO_CredLoad, CredStore and CredErase, the POSIX
 * command runner behind the allow-list, and the TLS transport against a
 * wolfSSL server in a child process with the wolfSSL test certificates. */

#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE
#define _DARWIN_C_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/socket.h>
#include <netinet/in.h>

#include <wolffdo/port/cred_file.h>
#include <wolffdo/port/cred_flash.h>
#include <wolffdo/port/cmd_posix.h>
#include <wolffdo/port/cmd_allow.h>
#include <wolffdo/port/net_posix.h>
#include <wolffdo/port/net_tls.h>
#include "test_suite.h"

static void fill_cred(WOLFFDO_CRED* c, uint8_t seed)
{
    static const uint8_t rv[] = { 0x81, 0x81, 0x82, 0x0C, 0x41, 0x01 };
    size_t i;

    memset(c, 0, sizeof(*c));
    c->active = 1;
    c->protVer = WOLFFDO_PROTVER;
    c->hmacType = WOLFFDO_HMAC_SHA256;
    c->deviceInfoLen = 4u;
    memcpy(c->deviceInfo, "port", 4u);
    for (i = 0u; i < WOLFFDO_GUID_SZ; i++) {
        c->guid[i] = (uint8_t)(seed + i);
    }
    memcpy(c->rvInfo, rv, sizeof(rv));
    c->rvInfoLen = sizeof(rv);
    c->pubKeyHash.type = WOLFFDO_HASH_SHA256;
    c->pubKeyHash.len = 32u;
    memset(c->pubKeyHash.val, seed, 32u);
    c->hmacRefLen = 16u;
    memset(c->hmacRef, (int)(seed ^ 0xFFu), 16u);
}

/* the store contract every backend must meet: empty, one generation,
 * the next one in the other slot, erased again */
static int store_contract(const WOLFFDO_CRED_CB* cb, void* ctx)
{
    WOLFFDO_CRED c;
    WOLFFDO_CRED d;
    static uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];

    CHECK(wolfFDO_CredErase(cb, ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CredLoad(cb, ctx, &d, scratch, sizeof(scratch)) ==
          WOLFFDO_E_NOT_FOUND);
    fill_cred(&c, 0x50u);
    CHECK(wolfFDO_CredStore(cb, ctx, &c, scratch, sizeof(scratch)) ==
          WOLFFDO_SUCCESS);
    CHECK(c.gen == 1u);
    CHECK(wolfFDO_CredLoad(cb, ctx, &d, scratch, sizeof(scratch)) ==
          WOLFFDO_SUCCESS);
    CHECK(d.gen == 1u && d.guid[0] == 0x50u && d.deviceInfoLen == 4u);
    c.guid[0] = 0x51u;
    CHECK(wolfFDO_CredStore(cb, ctx, &c, scratch, sizeof(scratch)) ==
          WOLFFDO_SUCCESS);
    CHECK(c.gen == 2u);
    CHECK(wolfFDO_CredLoad(cb, ctx, &d, scratch, sizeof(scratch)) ==
          WOLFFDO_SUCCESS);
    CHECK(d.gen == 2u && d.guid[0] == 0x51u);
    CHECK(wolfFDO_CredErase(cb, ctx) == WOLFFDO_SUCCESS);
    CHECK(wolfFDO_CredLoad(cb, ctx, &d, scratch, sizeof(scratch)) ==
          WOLFFDO_E_NOT_FOUND);
    return 0;
}

/* ----- cred_file: two files next to a base path ----- */

static int test_cred_file(void)
{
    static uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];
    static char longBase[WOLFFDO_CRED_FILE_PATH_SZ + 1];
    static char dir[64];
    static char base[96];
    static char slotA[104];
    WOLFFDO_CRED_FILE f;
    WOLFFDO_CRED d;
    const char* tmp = getenv("TMPDIR");

    memset(longBase, 'p', sizeof(longBase) - 1u);
    CHECK(wolfFDO_CredFileInit(&f, longBase) == WOLFFDO_E_INVALID_ARG);
    CHECK(wolfFDO_CredFileInit(&f, NULL) == WOLFFDO_E_INVALID_ARG);

    snprintf(dir, sizeof(dir), "%s/wolffdo-XXXXXX",
             (tmp != NULL) ? tmp : "/tmp");
    CHECK(mkdtemp(dir) != NULL);
    snprintf(base, sizeof(base), "%s/cred", dir);
    CHECK(wolfFDO_CredFileInit(&f, base) == WOLFFDO_SUCCESS);
    CHECK(store_contract(&wolfFDO_CredFile, &f) == 0);

    /* a slot that exists but cannot be read is a storage error, not an
     * empty device */
    snprintf(slotA, sizeof(slotA), "%s.a", base);
    CHECK(mkdir(slotA, 0700) == 0);
    CHECK(wolfFDO_CredLoad(&wolfFDO_CredFile, &f, &d, scratch,
                           sizeof(scratch)) == WOLFFDO_E_STORAGE);
    CHECK(rmdir(slotA) == 0);
    CHECK(rmdir(dir) == 0);
    return 0;
}

/* ----- cred_flash: a RAM-backed sector pair behind the read op ----- */

#define FLASH_SECTOR 2048u
#define FLASH_A      0x1000u
#define FLASH_B      0x2000u

static uint8_t flashMem[2][FLASH_SECTOR];
static int flashEraseFails;
static int flashReadFails;

static uint8_t* flash_at(uint32_t addr, size_t len)
{
    if (len > FLASH_SECTOR) {
        return NULL;
    }
    if (addr == FLASH_A) {
        return flashMem[0];
    }
    if (addr == FLASH_B) {
        return flashMem[1];
    }
    return NULL;
}

static int flash_erase(uint32_t addr, size_t len)
{
    uint8_t* p = flash_at(addr, len);

    if ((p == NULL) || flashEraseFails) {
        return -1;
    }
    memset(p, 0xFF, FLASH_SECTOR);
    return 0;
}

static int flash_write(uint32_t addr, const uint8_t* data, size_t len)
{
    uint8_t* p = flash_at(addr, len);

    if (p == NULL) {
        return -1;
    }
    memcpy(p, data, len);
    return 0;
}

static int flash_read(uint32_t addr, uint8_t* buf, size_t len)
{
    const uint8_t* p = flash_at(addr, len);

    if ((p == NULL) || flashReadFails) {
        return -1;
    }
    memcpy(buf, p, len);
    return 0;
}

static const WOLFFDO_FLASH_OPS flashOps = { flash_erase, flash_write,
                                            flash_read };

/* the memory-mapped form (no read op) takes a 32-bit address, so only the
 * read-op form runs on the host */
static int test_cred_flash(void)
{
    static uint8_t scratch[2 * WOLFFDO_CRED_MAX_SZ];
    WOLFFDO_CRED_FLASH c;
    WOLFFDO_CRED cred;
    WOLFFDO_CRED d;

    CHECK(wolfFDO_CredFlashInit(&c, &flashOps, FLASH_A, FLASH_B, 0u) ==
          WOLFFDO_E_INVALID_ARG);
    CHECK(wolfFDO_CredFlashInit(&c, &flashOps, FLASH_A, FLASH_B,
                                FLASH_SECTOR) == WOLFFDO_SUCCESS);
    /* fresh flash reads as erased in both sectors */
    memset(flashMem, 0xFF, sizeof(flashMem));
    CHECK(wolfFDO_CredLoad(&wolfFDO_CredFlash, &c, &d, scratch,
                           sizeof(scratch)) == WOLFFDO_E_NOT_FOUND);
    CHECK(store_contract(&wolfFDO_CredFlash, &c) == 0);

    fill_cred(&cred, 0x60u);
    CHECK(wolfFDO_CredStore(&wolfFDO_CredFlash, &c, &cred, scratch,
                            sizeof(scratch)) == WOLFFDO_SUCCESS);
    flashEraseFails = 1;
    CHECK(wolfFDO_CredStore(&wolfFDO_CredFlash, &c, &cred, scratch,
                            sizeof(scratch)) == WOLFFDO_E_STORAGE);
    flashEraseFails = 0;
    CHECK(cred.gen == 1u);
    flashReadFails = 1;
    CHECK(wolfFDO_CredLoad(&wolfFDO_CredFlash, &c, &d, scratch,
                           sizeof(scratch)) == WOLFFDO_E_STORAGE);
    flashReadFails = 0;
    CHECK(wolfFDO_CredLoad(&wolfFDO_CredFlash, &c, &d, scratch,
                           sizeof(scratch)) == WOLFFDO_SUCCESS);
    CHECK(d.gen == 1u && d.guid[0] == 0x60u);
    return 0;
}

/* ----- cmd_posix behind cmd_allow ----- */

/* run to completion, collecting stdout up to outSz */
static int run_cmd(WOLFFDO_CMD_ALLOW* a, const char* const* argv,
                   char* out, size_t outSz, size_t* total, int* code)
{
    uint8_t chunk[64];
    uint8_t err[64];
    size_t outLen = 0u;
    size_t errLen = 0u;
    int done = 0;
    int polls = 0;

    *total = 0u;
    *code = -1;
    if (wolfFDO_CmdAllow.start(a, argv) != 0) {
        return -1;
    }
    while (!done && (polls < 5000)) {
        if (wolfFDO_CmdAllow.poll(a, chunk, sizeof(chunk), &outLen, err,
                                  sizeof(err), &errLen, code, &done) != 0) {
            return -1;
        }
        if ((outLen > 0u) && ((*total + outLen) <= outSz)) {
            memcpy(out + *total, chunk, outLen);
        }
        *total += outLen;
        if (!done) {
            usleep(1000);
            polls++;
        }
    }
    return done ? 0 : -1;
}

static int test_cmd_posix(void)
{
    static const char* const allowed[4] = { "/bin/echo", "/usr/bin/false",
                                            "/bin/sh", "/bin/sleep" };
    static const char* const echoArgv[3] = { "/bin/echo", "hello", NULL };
    static const char* const falseArgv[2] = { "/usr/bin/false", NULL };
    static const char* const trueArgv[2] = { "/bin/true", NULL };
    static const char* const sleepArgv[3] = { "/bin/sleep", "10", NULL };
    static const char* const bigArgv[4] = {
        "/bin/sh", "-c", "head -c 3000 /dev/zero | tr '\\0' x", NULL };
    static const char* const noneArgv[2] = { "/nonexistent/cmd", NULL };
    WOLFFDO_CMD_POSIX posix;
    WOLFFDO_CMD_ALLOW allow;
    char out[4096];
    size_t total = 0u;
    size_t outLen = 0u;
    size_t errLen = 0u;
    int code = 0;
    int done = 0;

    wolfFDO_CmdPosixInit(&posix);
    CHECK(wolfFDO_CmdAllowInit(&allow, &wolfFDO_CmdPosix, &posix, allowed,
                               4u) == WOLFFDO_SUCCESS);

    CHECK(run_cmd(&allow, echoArgv, out, sizeof(out), &total, &code) == 0);
    CHECK(code == 0 && total == 6u && memcmp(out, "hello\n", 6u) == 0);

    CHECK(run_cmd(&allow, falseArgv, out, sizeof(out), &total, &code) == 0);
    CHECK(code == 1 && total == 0u);

    /* not on the list: refused before anything runs */
    CHECK(wolfFDO_CmdAllow.start(&allow, trueArgv) != 0);
    CHECK(posix.pid == 0);

    /* listed but not there: exit code 127 from the child */
    CHECK(wolfFDO_CmdAllowInit(&allow, &wolfFDO_CmdPosix, &posix, noneArgv,
                               1u) == WOLFFDO_SUCCESS);
    CHECK(run_cmd(&allow, noneArgv, out, sizeof(out), &total, &code) == 0);
    CHECK(code == 127);
    CHECK(wolfFDO_CmdAllowInit(&allow, &wolfFDO_CmdPosix, &posix, allowed,
                               4u) == WOLFFDO_SUCCESS);

    /* output beyond the caller's buffer is dropped, the command still
     * completes */
    CHECK(run_cmd(&allow, bigArgv, out, sizeof(out), &total, &code) == 0);
    CHECK(code == 0 && total > 0u && total <= 3000u);

    /* a second start while one runs is refused; stop kills it */
    CHECK(wolfFDO_CmdAllow.start(&allow, sleepArgv) == 0);
    CHECK(wolfFDO_CmdAllow.start(&allow, echoArgv) != 0);
    CHECK(wolfFDO_CmdAllow.poll(&allow, NULL, 0u, &outLen, NULL, 0u, &errLen,
                                &code, &done) == 0);
    CHECK(!done);
    CHECK(wolfFDO_CmdAllow.stop(&allow) == 0);
    CHECK(posix.pid == 0);
    CHECK(wolfFDO_CmdAllow.poll(&allow, NULL, 0u, &outLen, NULL, 0u, &errLen,
                                &code, &done) != 0);
    return 0;
}

/* ----- net_tls against a wolfSSL server ----- */

#define TEST_CERT_DIR "lib/wolfssl/certs/"

static int read_file(const char* path, uint8_t* buf, size_t sz, size_t* len)
{
    FILE* fp = fopen(path, "rb");

    if (fp == NULL) {
        return -1;
    }
    *len = fread(buf, 1u, sz, fp);
    fclose(fp);
    return (*len > 0u && *len < sz) ? 0 : -1;
}

static int listen_loopback(uint16_t* port)
{
    struct sockaddr_in sa;
    socklen_t len = (socklen_t)sizeof(sa);
    int fd;

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if ((bind(fd, (struct sockaddr*)&sa, len) != 0) ||
        (listen(fd, 8) != 0) ||
        (getsockname(fd, (struct sockaddr*)&sa, &len) != 0)) {
        close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

/* TLS over a fresh POSIX transport */
static int tls_init(WOLFFDO_NET_TLS* n, WOLFFDO_NET_POSIX* tcp)
{
    wolfFDO_NetPosixInit(tcp);
    return wolfFDO_NetTlsInit(n, &wolfFDO_NetPosix, tcp);
}

/* the child: one TLS accept with the wolfSSL test server certificate,
 * echo "ok" for whatever arrives, then close with or without close_notify */
static pid_t serve_once(int lfd, int closeNotify)
{
    pid_t child = fork();

    if (child == 0) {
        WOLFSSL_CTX* ctx;
        WOLFSSL* ssl;
        uint8_t b[8];
        int cfd = accept(lfd, NULL, NULL);
        int ok = 0;

        ctx = wolfSSL_CTX_new(wolfTLS_server_method());
        if ((cfd >= 0) && (ctx != NULL) &&
            (wolfSSL_CTX_use_certificate_file(ctx, TEST_CERT_DIR "server-cert.pem",
                                              WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS) &&
            (wolfSSL_CTX_use_PrivateKey_file(ctx, TEST_CERT_DIR "server-key.pem",
                                             WOLFSSL_FILETYPE_PEM) == WOLFSSL_SUCCESS)) {
            ssl = wolfSSL_new(ctx);
            if ((ssl != NULL) && (wolfSSL_set_fd(ssl, cfd) == WOLFSSL_SUCCESS) &&
                (wolfSSL_accept(ssl) == WOLFSSL_SUCCESS) &&
                (wolfSSL_read(ssl, b, (int)sizeof(b)) > 0)) {
                ok = (wolfSSL_write(ssl, "ok", 2) == 2);
                if (closeNotify) {
                    (void)wolfSSL_shutdown(ssl);
                }
            }
            if (ssl != NULL) {
                wolfSSL_free(ssl);
            }
        }
        if (ctx != NULL) {
            wolfSSL_CTX_free(ctx);
        }
        if (cfd >= 0) {
            close(cfd);
        }
        _exit(ok ? 0 : 1);
    }
    return child;
}

/* connect, send a byte, read the echo and then the end of stream, close;
 * the child's status says whether the handshake completed on its side */
static int tls_exchange_ex(WOLFFDO_NET_TLS* n, int lfd, uint16_t port,
                           const WOLFFDO_HASH* rvHash, int closeNotify,
                           int* childOk)
{
    uint8_t b[8];
    size_t got = 0u;
    pid_t child;
    int status = 0;
    int ret;

    child = serve_once(lfd, closeNotify);
    if (child < 0) {
        return -1;
    }
    ret = wolfFDO_NetTls.connect(n, "127.0.0.1", port, 1, rvHash);
    if (ret == 0) {
        ret = wolfFDO_NetTls.send(n, (const uint8_t*)"x", 1u);
    }
    if (ret == 0) {
        ret = wolfFDO_NetTls.recv(n, b, sizeof(b), &got, 5000u);
    }
    if ((ret == 0) && ((got != 2u) || (memcmp(b, "ok", 2u) != 0))) {
        ret = -1;
    }
    /* the server's close reads as end of stream, which the HTTP layer
     * needs to tell a closed kept connection from a failure */
    if (ret == 0) {
        ret = wolfFDO_NetTls.recv(n, b, sizeof(b), &got, 5000u);
        if ((ret == 0) && (got != 0u)) {
            ret = -1;
        }
    }
    (void)wolfFDO_NetTls.close(n);
    (void)waitpid(child, &status, 0);
    *childOk = WIFEXITED(status) && (WEXITSTATUS(status) == 0);
    return ret;
}

static int tls_exchange(WOLFFDO_NET_TLS* n, int lfd, uint16_t port,
                        const WOLFFDO_HASH* rvHash, int* childOk)
{
    return tls_exchange_ex(n, lfd, port, rvHash, 1, childOk);
}

static int test_tls_server(void)
{
    static uint8_t ca[8192];
    static uint8_t der[2048];
    WOLFFDO_NET_POSIX tcp;
    WOLFFDO_NET_TLS n;
    WOLFFDO_HASH pin;
    size_t caLen = 0u;
    size_t derLen = 0u;
    uint16_t port = 0u;
    int lfd;
    int childOk = 0;

    if ((read_file(TEST_CERT_DIR "ca-cert.pem", ca, sizeof(ca), &caLen) != 0) ||
        (read_file(TEST_CERT_DIR "server-cert.der", der, sizeof(der),
                   &derLen) != 0)) {
        printf("  (wolfSSL test certificates not found, skipped)\n");
        return 0;
    }
    lfd = listen_loopback(&port);
    CHECK(lfd >= 0);

    /* CA mode: the chain verifies and the address matches the SAN */
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(wolfFDO_NetTlsSetCa(&n, ca, caLen, WOLFSSL_FILETYPE_PEM) == 0);
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) == 0);
    CHECK(childOk);
    wolfFDO_NetTlsFree(&n);

    /* pin mode: the certificate hash alone, with no CA */
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA256, der, derLen, &pin) == 0);
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(wolfFDO_NetTlsSetPin(&n, &pin) == 0);
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) == 0);
    CHECK(childOk);
    wolfFDO_NetTlsFree(&n);

    /* a server that closes without close_notify: still end of stream */
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(wolfFDO_NetTlsSetPin(&n, &pin) == 0);
    CHECK(tls_exchange_ex(&n, lfd, port, NULL, 0, &childOk) == 0);
    CHECK(childOk);
    wolfFDO_NetTlsFree(&n);

    /* the RendezvousInfo certificate hash takes the same path */
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(tls_exchange(&n, lfd, port, &pin, &childOk) == 0);
    CHECK(childOk);
    wolfFDO_NetTlsFree(&n);

    /* a pin for another certificate: refused during the handshake */
    pin.val[3] ^= 0x01u;
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(wolfFDO_NetTlsSetPin(&n, &pin) == 0);
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) != 0);
    CHECK(!childOk);
    CHECK(tcp.fd < 0 && n.ssl == NULL);
    wolfFDO_NetTlsFree(&n);

    /* a CA that did not issue the certificate */
    CHECK(tls_init(&n, &tcp) == 0);
    CHECK(wolfFDO_NetTlsSetCa(&n, der, derLen, WOLFSSL_FILETYPE_ASN1) == 0);
    pin.val[3] ^= 0x01u;
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) != 0);
    wolfFDO_NetTlsFree(&n);

    /* the development bypass takes any certificate, but never overrides a
     * pin that is there */
    CHECK(tls_init(&n, &tcp) == 0);
    n.allowUnverified = 1;
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) == 0);
    CHECK(childOk);
    wolfFDO_NetTlsFree(&n);
    CHECK(tls_init(&n, &tcp) == 0);
    n.allowUnverified = 1;
    pin.val[3] ^= 0x01u;
    CHECK(wolfFDO_NetTlsSetPin(&n, &pin) == 0);
    CHECK(tls_exchange(&n, lfd, port, NULL, &childOk) != 0);
    wolfFDO_NetTlsFree(&n);
    CHECK(tls_init(&n, &tcp) == 0);
    n.allowUnverified = 1;
    CHECK(tls_exchange(&n, lfd, port, &pin, &childOk) != 0);
    wolfFDO_NetTlsFree(&n);
    close(lfd);
    return 0;
}

int test_port(void)
{
    int failures = 0;

    printf("--- Ports ---\n");
    RUN(test_cred_file);
    RUN(test_cred_flash);
    RUN(test_cmd_posix);
    RUN(test_tls_server);
    return failures;
}
