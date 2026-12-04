/* test_wolfip.c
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

/* The wolfIP transport against the mock Owner over real TCP: two wolfIP
 * stacks in one process joined by in-memory Ethernet queues. The device
 * stack (10.0.0.2) runs src/port/net_wolfip.c; the server stack (10.0.0.1)
 * answers DNS for "localhost" and hands each TCP connection on port 9998
 * to the mock. The server runs inside the device's link poll and the clock
 * advances one millisecond per reading, so every case is deterministic and
 * a timeout costs no real time. */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wolffdo/port/key_sw.h>
#include <wolffdo/port/net_wolfip.h>
#include <wolffdo/port/net_tls.h>
#include "test_suite.h"
#include "mock_owner.h"

#define SERVER_IP    "10.0.0.1"
#define DEVICE_IP    "10.0.0.2"
#define MOCK_PORT    9998u
#define FRAME_MAX    1536u
#define LINK_FRAMES  64u
#define CLOSE_GRACE  200u                /* quiet polls before a cut close */
#define CERT_DIR     "lib/wolfssl/certs/"

typedef struct {
    uint8_t  frame[LINK_FRAMES][FRAME_MAX];
    uint32_t len[LINK_FRAMES];
    unsigned head;
    unsigned count;
} LINK_QUEUE;

typedef struct {
    int      listenFd;
    int      dnsFd;
    int      fd;                       /* the connection being served */
    int      closing;
    int      echo;                     /* send the request bytes back */
    uint32_t echoDelayMs;              /* ...this long after they came */
    uint32_t echoAt;
    int      closeAfterReply;          /* close once the reply is out */
    int      closeEachReply;           /* close as soon as a reply is queued */
    int      tls;                      /* serve TLS with the test cert */
    int      tlsStall;                 /* accept TCP, never answer TLS */
    int      partialRecord;            /* after the handshake, part of a
                                        * record and then nothing */
    int      partialSent;
    int      handshook;
    unsigned grace;
    unsigned accepted;
    WOLFSSL* ssl;
    size_t   outLen;
    size_t   outPos;
    uint8_t  out[1024];
} BRIDGE;

typedef struct {
    uint8_t slot[2][WOLFFDO_CRED_MAX_SZ];
    size_t  len[2];
} MEM_STORE;

static LINK_QUEUE toServer;
static LINK_QUEUE toDevice;
static BRIDGE br;
static struct wolfIP* dev;
static struct wolfIP* srv;
static uint32_t clockMs;
static MOCK_OWNER m;
static WC_RNG rng;
static WOLFFDO_NET_WOLFIP net;
static WOLFFDO_CTX ctx;
static MEM_STORE store;
static uint8_t buf[WOLFFDO_MAX_MSG_SZ];
static uint8_t firmware[1000];
static size_t sunk;
static WOLFSSL_CTX* srvTls;
static WOLFFDO_NET_TLS tlsNet;
static int useTls;                     /* the device runs net_tls on top */

uint32_t wolfIP_getrandom(void);
uint32_t wolfIP_getrandom(void)
{
    uint32_t r = 0u;

    (void)wc_RNG_GenerateBlock(&rng, (byte*)&r, sizeof(r));
    return r;
}

static uint32_t now_ms(void)
{
    return ++clockMs;
}

static int queue_push(LINK_QUEUE* q, const void* frame, uint32_t len)
{
    unsigned slot;

    /* a full wire drops the frame, as a real one would */
    if ((len <= FRAME_MAX) && (q->count < LINK_FRAMES)) {
        slot = (q->head + q->count) % LINK_FRAMES;
        memcpy(q->frame[slot], frame, len);
        q->len[slot] = len;
        q->count++;
    }
    return (int)len;
}

static int queue_pop(LINK_QUEUE* q, void* frame, uint32_t len)
{
    uint32_t n;

    if (q->count == 0u) {
        return 0;
    }
    n = (q->len[q->head] < len) ? q->len[q->head] : len;
    memcpy(frame, q->frame[q->head], n);
    q->head = (q->head + 1u) % LINK_FRAMES;
    q->count--;
    return (int)n;
}

/* A DNS answer for "localhost" and "example.com" (the name in the test
 * server certificate), both 10.0.0.1, NXDOMAIN for anything else */
static void dns_serve(void)
{
    static const uint8_t localhost[11] = {
        9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0 };
    static const uint8_t example[13] = {
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0 };
    static const uint8_t answer[16] = {
        0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C,
        0x00, 0x04, 10, 0, 0, 1 };
    struct wolfIP_sockaddr_in from;
    socklen_t fromLen = sizeof(from);
    uint8_t q[256];
    uint8_t a[256 + sizeof(answer)];
    size_t qEnd = 12u;
    size_t aLen;
    int known;
    int r;

    r = wolfIP_sock_recvfrom(srv, br.dnsFd, q, sizeof(q), 0,
                             (struct wolfIP_sockaddr*)&from, &fromLen);
    if (r < 12) {
        return;
    }
    while ((qEnd < (size_t)r) && (q[qEnd] != 0u)) {
        qEnd += (size_t)q[qEnd] + 1u;
    }
    qEnd += 5u;
    if (qEnd > (size_t)r) {
        return;
    }
    known = (((qEnd - 16u) == sizeof(localhost)) &&
             (memcmp(q + 12, localhost, sizeof(localhost)) == 0)) ||
            (((qEnd - 16u) == sizeof(example)) &&
             (memcmp(q + 12, example, sizeof(example)) == 0));
    memcpy(a, q, qEnd);
    a[2] = 0x81;
    a[3] = known ? 0x80 : 0x83;
    a[6] = 0;
    a[7] = known ? 1 : 0;
    memset(a + 8, 0, 4);
    aLen = qEnd;
    if (known) {
        memcpy(a + aLen, answer, sizeof(answer));
        aLen += sizeof(answer);
    }
    (void)wolfIP_sock_sendto(srv, br.dnsFd, a, aLen, 0,
                             (struct wolfIP_sockaddr*)&from, fromLen);
}

/* an application data record header for 64 bytes, and 10 of them */
static const uint8_t partialRec[15] = { 0x17, 0x03, 0x03, 0x00, 0x40 };

/* a TLS call on the server that did not complete: wait or give up */
static int srv_tls_wait(int r)
{
    int err = wolfSSL_get_error(br.ssl, r);

    return ((err == WOLFSSL_ERROR_WANT_READ) ||
            (err == WOLFSSL_ERROR_WANT_WRITE)) ? -WOLFIP_EAGAIN : -1;
}

/* the server end of the connection, plain or TLS through wolfIP's own
 * wolfSSL I/O: bytes, -WOLFIP_EAGAIN to wait, anything else ends it */
static int srv_io_recv(uint8_t* b, size_t sz)
{
    int r;

    if (br.ssl == NULL) {
        return wolfIP_sock_recv(srv, br.fd, b, sz, 0);
    }
    if (br.tlsStall) {
        return -WOLFIP_EAGAIN;
    }
    if (!br.handshook) {
        r = wolfSSL_accept(br.ssl);
        if (r != WOLFSSL_SUCCESS) {
            return srv_tls_wait(r);
        }
        br.handshook = 1;
    }
    r = wolfSSL_read(br.ssl, b, (int)sz);
    return (r > 0) ? r : srv_tls_wait(r);
}

static int srv_io_send(const uint8_t* b, size_t sz)
{
    int r;

    if (br.ssl == NULL) {
        return wolfIP_sock_send(srv, br.fd, b, sz, 0);
    }
    if (!br.handshook) {
        return -WOLFIP_EAGAIN;
    }
    r = wolfSSL_write(br.ssl, b, (int)sz);
    return (r > 0) ? r : srv_tls_wait(r);
}

/* the server drops the TLS session without close_notify */
static void srv_tls_drop(void)
{
    if (br.ssl != NULL) {
        wolfSSL_CleanupIO_wolfIP(br.ssl);
        wolfSSL_free(br.ssl);
        br.ssl = NULL;
    }
}

/* One step of the server: the request bytes of the open connection go to
 * the mock and its reply goes back. The agent keeps the connection for its
 * next message, so the server closes only when the device does, or, with
 * closeAfterReply, once the device has sent nothing for CLOSE_GRACE polls
 * after a reply: the device is then still waiting on a reply the mock cut
 * short, while a complete reply is followed by the next request at once. */
static void server_pump(void)
{
    struct wolfIP_sockaddr_in peer;
    socklen_t peerLen = sizeof(peer);
    uint8_t tmp[512];
    size_t got = 0u;
    size_t room;
    int r;

    (void)wolfIP_poll(srv, (uint64_t)clockMs);
    dns_serve();
    if (br.fd < 0) {
        r = wolfIP_sock_accept(srv, br.listenFd,
                               (struct wolfIP_sockaddr*)&peer, &peerLen);
        if (r >= 0) {
            br.fd = r;
            br.closing = 0;
            br.grace = 0u;
            br.outLen = 0u;
            br.outPos = 0u;
            br.accepted++;
            br.handshook = 0;
            if (br.tls) {
                br.ssl = wolfSSL_new(srvTls);
                if ((br.ssl == NULL) ||
                    (wolfSSL_SetIO_wolfIP(br.ssl, br.fd) != 0)) {
                    br.closing = 1;
                }
            }
            (void)mockNet.connect(&m, SERVER_IP, (uint16_t)MOCK_PORT, 0, NULL);
        }
        return;
    }
    if (br.closing) {
        srv_tls_drop();
        if (wolfIP_sock_close(srv, br.fd) != -WOLFIP_EAGAIN) {
            br.fd = -1;
        }
        return;
    }
    if (br.partialRecord && br.handshook) {
        if (!br.partialSent &&
            (wolfIP_sock_send(srv, br.fd, partialRec, sizeof(partialRec),
                              0) == (int)sizeof(partialRec))) {
            br.partialSent = 1;
        }
        return;
    }
    room = sizeof(tmp);
    if (br.echo) {
        /* read no more than can be echoed: a slow reader holds the window */
        memmove(br.out, br.out + br.outPos, br.outLen - br.outPos);
        br.outLen -= br.outPos;
        br.outPos = 0u;
        if ((sizeof(br.out) - br.outLen) < room) {
            room = sizeof(br.out) - br.outLen;
        }
    }
    r = (room > 0u) ? srv_io_recv(tmp, room) : -WOLFIP_EAGAIN;
    if (r > 0) {
        br.grace = 0u;
    }
    if ((r > 0) && br.echo) {
        if (br.outLen == 0u) {
            br.echoAt = clockMs;
        }
        memcpy(br.out + br.outLen, tmp, (size_t)r);
        br.outLen += (size_t)r;
    }
    else if (r > 0) {
        if (mockNet.send(&m, tmp, (size_t)r) != 0) {
            br.closing = 1;
            return;
        }
    }
    else if (r != -WOLFIP_EAGAIN) {
        br.closing = 1;
        return;
    }
    if ((br.outPos == br.outLen) && !br.echo) {
        if ((mockNet.recv(&m, br.out, sizeof(br.out), &got, 0u) == 0) &&
            (got > 0u)) {
            br.outLen = got;
            br.outPos = 0u;
        }
        else if (br.closeEachReply && (m.respLen > 0u) &&
                 (m.respPos == m.respLen)) {
            br.closing = 1;
            return;
        }
        else if (br.closeAfterReply && (m.respLen > 0u) &&
                 (m.respPos == m.respLen) && (++br.grace >= CLOSE_GRACE)) {
            br.closing = 1;
            return;
        }
    }
    if ((br.outPos < br.outLen) &&
        (!br.echo || ((clockMs - br.echoAt) >= br.echoDelayMs))) {
        r = srv_io_send(br.out + br.outPos, br.outLen - br.outPos);
        if (r > 0) {
            br.outPos += (size_t)r;
        }
        else if ((r != -WOLFIP_EAGAIN) && (r != 0)) {
            br.closing = 1;
        }
    }
}

static int dev_poll(struct wolfIP_ll_dev* ll, void* frame, uint32_t len)
{
    (void)ll;
    server_pump();
    return queue_pop(&toDevice, frame, len);
}

static int dev_send(struct wolfIP_ll_dev* ll, void* frame, uint32_t len)
{
    (void)ll;
    return queue_push(&toServer, frame, len);
}

static int srv_poll(struct wolfIP_ll_dev* ll, void* frame, uint32_t len)
{
    (void)ll;
    return queue_pop(&toServer, frame, len);
}

static int srv_send(struct wolfIP_ll_dev* ll, void* frame, uint32_t len)
{
    (void)ll;
    return queue_push(&toDevice, frame, len);
}

static void stacks_down(void)
{
    srv_tls_drop();
    if (useTls) {
        wolfFDO_NetTlsFree(&tlsNet);
        useTls = 0;
    }
    free(srv);
    srv = NULL;
}

/* fresh stacks, wire and server for every case */
static int stacks_up(void)
{
    static const uint8_t devMac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x02 };
    static const uint8_t srvMac[6] = { 0x02, 0x00, 0x00, 0x00, 0x00, 0x01 };
    struct wolfIP_ll_dev* ll;
    struct wolfIP_sockaddr_in addr;

    memset(&toServer, 0, sizeof(toServer));
    memset(&toDevice, 0, sizeof(toDevice));
    memset(&br, 0, sizeof(br));
    br.fd = -1;

    /* the device stack the way the board brings it up */
    wolfIP_init_static(&dev);
    ll = wolfIP_getdev(dev);
    CHECK(ll != NULL);
    memcpy(ll->mac, devMac, sizeof(devMac));
    strncpy(ll->ifname, "dev0", sizeof(ll->ifname) - 1u);
    ll->poll = dev_poll;
    ll->send = dev_send;
    wolfIP_ipconfig_set(dev, atoip4(DEVICE_IP), atoip4("255.255.255.0"),
                        atoip4(SERVER_IP));

    srv = (struct wolfIP*)calloc(1u, wolfIP_instance_size());
    CHECK(srv != NULL);
    wolfIP_init(srv);
    ll = wolfIP_getdev(srv);
    CHECK(ll != NULL);
    memcpy(ll->mac, srvMac, sizeof(srvMac));
    strncpy(ll->ifname, "srv0", sizeof(ll->ifname) - 1u);
    ll->poll = srv_poll;
    ll->send = srv_send;
    wolfIP_ipconfig_set(srv, atoip4(SERVER_IP), atoip4("255.255.255.0"), 0u);

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = ee16(MOCK_PORT);
    br.listenFd = wolfIP_sock_socket(srv, AF_INET, IPSTACK_SOCK_STREAM, 0);
    CHECK(br.listenFd >= 0);
    CHECK(wolfIP_sock_bind(srv, br.listenFd, (struct wolfIP_sockaddr*)&addr,
                           sizeof(addr)) == 0);
    CHECK(wolfIP_sock_listen(srv, br.listenFd, 1) == 0);
    addr.sin_port = ee16(53u);
    br.dnsFd = wolfIP_sock_socket(srv, AF_INET, IPSTACK_SOCK_DGRAM, 0);
    CHECK(br.dnsFd >= 0);
    CHECK(wolfIP_sock_bind(srv, br.dnsFd, (struct wolfIP_sockaddr*)&addr,
                           sizeof(addr)) == 0);
    CHECK(wolfSSL_SetIO_wolfIP_CTX(srvTls, srv) == 0);

    CHECK(wolfFDO_NetWolfIPInit(&net, dev, now_ms) == WOLFFDO_SUCCESS);
    net.connectTimeoutMs = 3000u;
    return 0;
}

/* SHA-256 of the server certificate's DER */
static int cert_hash(WOLFFDO_HASH* h)
{
    static uint8_t der[2048];
    FILE* fp;
    size_t derLen = 0u;

    fp = fopen(CERT_DIR "server-cert.der", "rb");
    CHECK(fp != NULL);
    derLen = fread(der, 1u, sizeof(der), fp);
    fclose(fp);
    CHECK(derLen > 0u);
    CHECK(wolfFDO_Hash(WOLFFDO_HASH_SHA256, der, derLen, h) == 0);
    return 0;
}

#define TLS_PIN_NONE 2

/* the device runs net_tls over the wolfIP transport, pinned to the
 * server certificate (or to a hash one bit off it, or not pinned) */
static int tls_up(int wrongPin)
{
    WOLFFDO_HASH pin;

    CHECK(wolfFDO_NetTlsInit(&tlsNet, &wolfFDO_NetWolfIP, &net) ==
          WOLFFDO_SUCCESS);
    if (wrongPin != TLS_PIN_NONE) {
        CHECK(cert_hash(&pin) == 0);
        if (wrongPin) {
            pin.val[3] ^= 0x01u;
        }
        CHECK(wolfFDO_NetTlsSetPin(&tlsNet, &pin) == WOLFFDO_SUCCESS);
    }
    tlsNet.handshakeTimeoutMs = 2000u;
    useTls = 1;
    return 0;
}

/* every TCP slot of the device is free again: the transport closes each
 * connection fully, which the board's four slots depend on */
static int device_slots_free(void)
{
    int fds[4];
    int i;
    int ok = 1;

    for (i = 0; i < 4; i++) {
        fds[i] = wolfIP_sock_socket(dev, AF_INET, IPSTACK_SOCK_STREAM, 0);
        if (fds[i] < 0) {
            ok = 0;
        }
    }
    for (i = 0; i < 4; i++) {
        if (fds[i] >= 0) {
            (void)wolfIP_sock_close(dev, fds[i]);
        }
    }
    return ok;
}

static int mem_read(void* c, int slot, uint8_t* out, size_t sz, size_t* len)
{
    MEM_STORE* s = (MEM_STORE*)c;
    size_t n = (s->len[slot] < sz) ? s->len[slot] : sz;

    memcpy(out, s->slot[slot], n);
    *len = n;
    return 0;
}

static int mem_write(void* c, int slot, const uint8_t* in, size_t len)
{
    MEM_STORE* s = (MEM_STORE*)c;

    memcpy(s->slot[slot], in, len);
    s->len[slot] = len;
    return 0;
}

static int mem_erase(void* c, int slot)
{
    ((MEM_STORE*)c)->len[slot] = 0u;
    return 0;
}

static const WOLFFDO_CRED_CB memCb = { mem_read, mem_write, mem_erase };

#ifndef WOLFFDO_NO_DOWNLOAD
static int sk_begin(void* c, const char* name, size_t nameLen, uint32_t length)
{
    (void)c; (void)name; (void)nameLen; (void)length;
    return 0;
}

static int sk_write(void* c, const uint8_t* data, size_t len)
{
    (void)c; (void)data;
    sunk += len;
    return 0;
}

static int sk_end(void* c, int ok)
{
    (void)c; (void)ok;
    return 0;
}

static const WOLFFDO_DL_SINK countSink = { sk_begin, sk_write, sk_end };
#endif

/* the mock, a software device key and a context on the wolfIP transport */
static int device_up(ecc_key* key, WOLFFDO_KEY_SW* keySw,
                     WOLFFDO_DEVMOD* devmod, WOLFFDO_MODULE* mod,
                     WOLFFDO_DOWNLOAD* dl, WOLFFDO_CONFIG* cfg,
                     uint8_t* pub)
{
    word32 xLen = 32u;
    word32 yLen = 32u;

    CHECK(mock_owner_init(&m) == 0);
    CHECK(wc_ecc_init(key) == 0);
    CHECK(wc_ecc_make_key_ex(&rng, 32, key, ECC_SECP256R1) == 0);
    CHECK(wolfFDO_KeySwInit(keySw, &rng, key) == WOLFFDO_SUCCESS);
    CHECK(wc_ecc_export_public_raw(key, pub, &xLen, pub + 32, &yLen) == 0);
    m.devPub = pub;
    m.devPubLen = 64u;
    m.devSgType = WOLFFDO_SG_ES256;
    memset(&store, 0, sizeof(store));

    memset(devmod, 0, sizeof(*devmod));
    devmod->os = "test";
    devmod->arch = "wolfip";
    devmod->version = LIBWOLFFDO_VERSION_STRING;
    devmod->device = "wolfip-device";
    devmod->sep = ":";
    devmod->bin = "wolfip";
    memset(cfg, 0, sizeof(*cfg));
#ifndef WOLFFDO_NO_DOWNLOAD
    CHECK(wolfFDO_DownloadInit(dl, &countSink, NULL, mod) == WOLFFDO_SUCCESS);
    cfg->modules = mod;
    cfg->moduleCount = 1u;
    m.download = firmware;
    m.downloadLen = sizeof(firmware);
#else
    (void)mod; (void)dl;
#endif
    cfg->net = useTls ? &wolfFDO_NetTls : &wolfFDO_NetWolfIP;
    cfg->netCtx = useTls ? (void*)&tlsNet : (void*)&net;
    cfg->key = &wolfFDO_KeySw;
    cfg->keyCtx = keySw;
    cfg->cred = &memCb;
    cfg->credCtx = &store;
    cfg->rng = &rng;
    cfg->buf = buf;
    cfg->bufSz = sizeof(buf);
    cfg->allowCredReuse = 1;
    cfg->devmod = devmod;
    CHECK(wolfFDO_Init(&ctx, cfg) == 0);
    return 0;
}

/* DI then two onboardings with fdo.download, the RV and Owner found
 * through DNS; each server is one TCP connection, closed by the device
 * when it moves on */
static int test_wolfip_onboard(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    sunk = 0u;
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 0, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetCredential(&ctx) != NULL);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
#ifndef WOLFFDO_NO_DOWNLOAD
    CHECK(sunk == sizeof(firmware));
#endif
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 4u);
    CHECK(br.accepted >= 3u);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* the Owner closes halfway through the SetupDevice body: TO2 fails, no
 * slot is left behind, and the next onboarding succeeds */
static int test_wolfip_peer_close(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 0, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    m.cutAt = WOLFFDO_MSG_TO2_PROVE_DEVICE;
    br.closeAfterReply = 1;
    CHECK(wolfFDO_Onboard(&ctx) != WOLFFDO_SUCCESS);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    m.cutAt = 0;
    br.closeAfterReply = 0;
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* a server that closes every connection right after its reply, without
 * Connection: close: the agent finds each kept connection closed and sends
 * the message again on a fresh one */
static int test_wolfip_server_closes(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    br.closeEachReply = 1;
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 0, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
    /* kept alive, DI, the RV and the Owner take one connection each */
    CHECK(br.accepted > 3u);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* more than the send and receive windows hold, both ways: the server
 * echoes every byte */
static int test_wolfip_bulk(void)
{
    static uint8_t out[8000];
    static uint8_t in[8000];
    size_t total = 0u;
    size_t got = 0u;
    size_t i;

    CHECK(stacks_up() == 0);
    br.echo = 1;
    for (i = 0u; i < sizeof(out); i++) {
        out[i] = (uint8_t)(i * 7u);
    }
    CHECK(wolfFDO_NetWolfIP.connect(&net, "localhost", (uint16_t)MOCK_PORT, 0,
                                    NULL) == 0);
    CHECK(wolfFDO_NetWolfIP.send(&net, out, sizeof(out)) == 0);
    while (total < sizeof(in)) {
        CHECK(wolfFDO_NetWolfIP.recv(&net, in + total, sizeof(in) - total,
                                     &got, 1000u) == 0);
        CHECK(got > 0u);
        total += got;
    }
    CHECK(memcmp(in, out, sizeof(out)) == 0);
    CHECK(wolfFDO_NetWolfIP.close(&net) == 0);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* a name the DNS server does not know */
static int test_wolfip_dns_fail(void)
{
    CHECK(stacks_up() == 0);
    CHECK(wolfFDO_NetWolfIP.connect(&net, "nowhere.example",
                                    (uint16_t)MOCK_PORT, 0, NULL) != 0);
    CHECK(net.lastOp == WOLFFDO_NET_WOLFIP_OP_DNS);
    CHECK(net.fd < 0);
    stacks_down();
    return 0;
}

/* nothing listens on the port */
static int test_wolfip_refused(void)
{
    CHECK(stacks_up() == 0);
    CHECK(wolfFDO_NetWolfIP.connect(&net, SERVER_IP, 9u, 0, NULL) != 0);
    CHECK(net.lastOp == WOLFFDO_NET_WOLFIP_OP_CONNECT);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* the server accepts and never answers: recv gives up at its deadline */
static int test_wolfip_recv_timeout(void)
{
    uint8_t in[16];
    size_t got = 0u;

    CHECK(stacks_up() == 0);
    CHECK(mock_owner_init(&m) == 0);
    CHECK(wolfFDO_NetWolfIP.connect(&net, "localhost", (uint16_t)MOCK_PORT, 0,
                                    NULL) == 0);
    CHECK(wolfFDO_NetWolfIP.recv(&net, in, sizeof(in), &got, 500u) != 0);
    CHECK(net.lastOp == WOLFFDO_NET_WOLFIP_OP_RECV);
    CHECK(wolfFDO_NetWolfIP.close(&net) == 0);
    CHECK(net.fd < 0);
    mock_owner_free(&m);
    stacks_down();
    return 0;
}

/* TLS is not offered on this transport */
static int test_wolfip_tls_refused(void)
{
    CHECK(stacks_up() == 0);
    CHECK(wolfFDO_NetWolfIP.connect(&net, SERVER_IP, (uint16_t)MOCK_PORT, 1,
                                    NULL) != 0);
    CHECK(net.fd < 0);
    stacks_down();
    return 0;
}

/* DI over TLS, then two onboardings whose RendezvousInfo and Owner
 * address say https: every server is reached through TLS over wolfIP */
static int test_wolfip_tls_onboard(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    br.tls = 1;
    m.https = 1;
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER) == 0);
    sunk = 0u;
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 1, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
#ifndef WOLFFDO_NO_DOWNLOAD
    CHECK(sunk == sizeof(firmware));
#endif
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 4u);
    CHECK(br.accepted >= 3u);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* a pin for another certificate: the handshake is refused and the slot
 * comes back */
static int test_wolfip_tls_wrong_pin(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(tls_up(1) == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    br.tls = 1;
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 1, NULL, 0u) !=
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_GetCredential(&ctx) == NULL);
    CHECK(net.fd < 0);
    CHECK(tlsNet.ssl == NULL);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* a TLS server that closes after every reply without close_notify: the
 * closed kept connection reads as end of stream and the message goes
 * again on a fresh TLS connection */
static int test_wolfip_tls_server_closes(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    br.tls = 1;
    br.closeEachReply = 1;
    m.https = 1;
    CHECK(mock_owner_set_protver(&m, WOLFFDO_PROTVER) == 0);
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 1, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
    CHECK(br.accepted > 3u);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* the server takes the connection and never answers the ClientHello: the
 * handshake gives up at its timeout */
static int test_wolfip_tls_stall(void)
{
    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    CHECK(mock_owner_init(&m) == 0);
    br.tls = 1;
    br.tlsStall = 1;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 NULL) != 0);
    CHECK(net.lastOp == WOLFFDO_NET_WOLFIP_OP_RECV);
    CHECK(net.fd < 0);
    CHECK(tlsNet.ssl == NULL);
    CHECK(device_slots_free());
    mock_owner_free(&m);
    stacks_down();
    return 0;
}

/* TLS records larger than the TCP windows, both ways: the server echoes
 * every byte it decrypts */
static int test_wolfip_tls_bulk(void)
{
    static uint8_t out[8000];
    static uint8_t in[8000];
    size_t total = 0u;
    size_t got = 0u;
    size_t i;

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    br.tls = 1;
    br.echo = 1;
    for (i = 0u; i < sizeof(out); i++) {
        out[i] = (uint8_t)(i * 7u);
    }
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 NULL) == 0);
    CHECK(wolfFDO_NetTls.send(&tlsNet, out, sizeof(out)) == 0);
    while (total < sizeof(in)) {
        CHECK(wolfFDO_NetTls.recv(&tlsNet, in + total, sizeof(in) - total,
                                  &got, 1000u) == 0);
        CHECK(got > 0u);
        total += got;
    }
    CHECK(memcmp(in, out, sizeof(out)) == 0);
    CHECK(wolfFDO_NetTls.close(&tlsNet) == 0);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* the certificate hash from RendezvousInfo verifies the server with no
 * pin configured, and decides over a pin that is */
static int test_wolfip_tls_rv_hash(void)
{
    WOLFFDO_HASH h;

    CHECK(stacks_up() == 0);
    CHECK(tls_up(TLS_PIN_NONE) == 0);
    CHECK(cert_hash(&h) == 0);
    br.tls = 1;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 &h) == 0);
    CHECK(wolfFDO_NetTls.close(&tlsNet) == 0);
    wolfFDO_NetTlsFree(&tlsNet);
    CHECK(tls_up(0) == 0);
    h.val[3] ^= 0x01u;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 &h) != 0);
    CHECK(tlsNet.ssl == NULL);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* CA mode: the chain verifies for the name in the certificate, and the
 * same server reached by its address is refused, since the certificate
 * binds 127.0.0.1 only */
static int test_wolfip_tls_ca(void)
{
    static uint8_t ca[8192];
    FILE* fp;
    size_t caLen = 0u;

    fp = fopen(CERT_DIR "ca-cert.pem", "rb");
    CHECK(fp != NULL);
    caLen = fread(ca, 1u, sizeof(ca), fp);
    fclose(fp);
    CHECK(caLen > 0u);
    CHECK(stacks_up() == 0);
    CHECK(tls_up(TLS_PIN_NONE) == 0);
    CHECK(wolfFDO_NetTlsSetCa(&tlsNet, ca, caLen, WOLFSSL_FILETYPE_PEM) ==
          WOLFFDO_SUCCESS);
    br.tls = 1;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "example.com", (uint16_t)MOCK_PORT,
                                 1, NULL) == 0);
    CHECK(wolfFDO_NetTls.close(&tlsNet) == 0);
    CHECK(wolfFDO_NetTls.connect(&tlsNet, SERVER_IP, (uint16_t)MOCK_PORT, 1,
                                 NULL) != 0);
    CHECK(tlsNet.ssl == NULL);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* a record that stops partway: the read gives up at its own timeout
 * rather than waiting for the rest or for the handshake timeout */
static int test_wolfip_tls_partial_record(void)
{
    uint8_t in[64];
    size_t got = 0u;
    uint32_t start;

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    br.tls = 1;
    br.partialRecord = 1;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 NULL) == 0);
    start = clockMs;
    CHECK(wolfFDO_NetTls.recv(&tlsNet, in, sizeof(in), &got, 500u) != 0);
    CHECK(br.partialSent);
    CHECK((clockMs - start) >= 500u);
    CHECK((clockMs - start) < 1500u);
    CHECK(wolfFDO_NetTls.close(&tlsNet) == 0);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* a read that times out leaves the session usable: the next read, with
 * nothing sent in between, gets the record the server sends later */
static int test_wolfip_tls_read_timeout(void)
{
    static const uint8_t ping[4] = { 'p', 'i', 'n', 'g' };
    uint8_t in[16];
    size_t got = 0u;

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    br.tls = 1;
    br.echo = 1;
    br.echoDelayMs = 1000u;
    CHECK(wolfFDO_NetTls.connect(&tlsNet, "localhost", (uint16_t)MOCK_PORT, 1,
                                 NULL) == 0);
    CHECK(wolfFDO_NetTls.send(&tlsNet, ping, sizeof(ping)) == 0);
    CHECK(wolfFDO_NetTls.recv(&tlsNet, in, sizeof(in), &got, 300u) != 0);
    CHECK(wolfFDO_NetTls.recv(&tlsNet, in, sizeof(in), &got, 2000u) == 0);
    CHECK((got == sizeof(ping)) && (memcmp(in, ping, sizeof(ping)) == 0));
    CHECK(wolfFDO_NetTls.close(&tlsNet) == 0);
    CHECK(device_slots_free());
    stacks_down();
    return 0;
}

/* plain http through the TLS layer is the wolfIP transport untouched */
static int test_wolfip_tls_plain(void)
{
    ecc_key key;
    WOLFFDO_KEY_SW keySw;
    WOLFFDO_DEVMOD devmod;
    WOLFFDO_MODULE mod;
    WOLFFDO_DOWNLOAD dl;
    WOLFFDO_CONFIG cfg;
    uint8_t pub[64];

    CHECK(stacks_up() == 0);
    CHECK(tls_up(0) == 0);
    CHECK(device_up(&key, &keySw, &devmod, &mod, &dl, &cfg, pub) == 0);
    CHECK(wolfFDO_DI(&ctx, "localhost", (uint16_t)MOCK_PORT, 0, NULL, 0u) ==
          WOLFFDO_SUCCESS);
    CHECK(wolfFDO_Onboard(&ctx) == WOLFFDO_SUCCESS);
    CHECK(m.eatVerified == 2u);
    CHECK(net.fd < 0);
    CHECK(device_slots_free());
    wolfFDO_Free(&ctx);
    mock_owner_free(&m);
    wc_ecc_free(&key);
    stacks_down();
    return 0;
}

/* the server end of the TLS cases: the wolfSSL test server certificate */
static int server_tls_up(void)
{
    CHECK(wolfSSL_Init() == WOLFSSL_SUCCESS);
    srvTls = wolfSSL_CTX_new(wolfTLS_server_method());
    CHECK(srvTls != NULL);
    CHECK(wolfSSL_CTX_use_certificate_file(srvTls, CERT_DIR "server-cert.pem",
                                           WOLFSSL_FILETYPE_PEM) ==
          WOLFSSL_SUCCESS);
    CHECK(wolfSSL_CTX_use_PrivateKey_file(srvTls, CERT_DIR "server-key.pem",
                                          WOLFSSL_FILETYPE_PEM) ==
          WOLFSSL_SUCCESS);
    return 0;
}

const char* testOnly;

int main(int argc, char** argv)
{
    int failures = 0;
    size_t i;

    testOnly = (argc > 1) ? argv[1] : NULL;
    if (wc_InitRng(&rng) != 0) {
        printf("RNG init failed\n");
        return 1;
    }
    for (i = 0u; i < sizeof(firmware); i++) {
        firmware[i] = (uint8_t)i;
    }
    if (server_tls_up() != 0) {
        printf("TLS server init failed\n");
        return 1;
    }
    printf("--- wolfIP transport against the mock Owner ---\n");
    RUN(test_wolfip_onboard);
    RUN(test_wolfip_peer_close);
    RUN(test_wolfip_server_closes);
    RUN(test_wolfip_bulk);
    RUN(test_wolfip_dns_fail);
    RUN(test_wolfip_refused);
    RUN(test_wolfip_recv_timeout);
    RUN(test_wolfip_tls_refused);
    RUN(test_wolfip_tls_onboard);
    RUN(test_wolfip_tls_wrong_pin);
    RUN(test_wolfip_tls_server_closes);
    RUN(test_wolfip_tls_stall);
    RUN(test_wolfip_tls_bulk);
    RUN(test_wolfip_tls_rv_hash);
    RUN(test_wolfip_tls_ca);
    RUN(test_wolfip_tls_partial_record);
    RUN(test_wolfip_tls_read_timeout);
    RUN(test_wolfip_tls_plain);
    wolfSSL_CTX_free(srvTls);
    (void)wolfSSL_Cleanup();
    wc_FreeRng(&rng);
    printf("=== Results: %s ===\n", (failures == 0) ? "ALL PASSED" : "FAILURES");
    return (failures == 0) ? 0 : 1;
}
