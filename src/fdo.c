/* fdo.c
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

/* Device agent context: one configuration, one credential and the three
 * protocols run from it. Rendezvous Servers come from the credential and
 * Owner addresses from the rendezvous blob unless the caller names a host. */

#include <string.h>
#include "fdo_internal.h"

/* The transport addresses ctx->host; a name written there already is
 * used as it is. */
static int set_server(WOLFFDO_CTX* ctx, const char* host, uint16_t port,
                      int tls)
{
    int ret = WOLFFDO_E_BUFFER_SMALL;
    size_t len = strlen(host);

    if (host == ctx->host) {
        ret = wolfFDO_HttpSetServer(&ctx->http, ctx->host, port, tls);
    }
    else if (len < sizeof(ctx->host)) {
        memcpy(ctx->host, host, len + 1u);
        ret = wolfFDO_HttpSetServer(&ctx->http, ctx->host, port, tls);
    }
    return ret;
}

/* Where the credential store works: the configured scratch, else the
 * message buffer, which holds nothing of use while the store runs. */
static uint8_t* cred_scratch(const WOLFFDO_CONFIG* cfg, size_t* sz)
{
    if (cfg->scratch != NULL) {
        *sz = cfg->scratchSz;
        return cfg->scratch;
    }
    *sz = cfg->bufSz;
    return cfg->buf;
}

/* Make cred the current credential, through the store when there is one. */
static int adopt_cred(WOLFFDO_CTX* ctx, WOLFFDO_CRED* cred)
{
    int ret = WOLFFDO_SUCCESS;
    size_t sz = 0u;
    uint8_t* scratch;

    if (ctx->cfg->cred != NULL) {
        scratch = cred_scratch(ctx->cfg, &sz);
        ret = wolfFDO_CredStore(ctx->cfg->cred, ctx->cfg->credCtx, cred,
                                scratch, sz);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (cred != &ctx->cred) {
            memcpy(&ctx->cred, cred, sizeof(ctx->cred));
        }
        ctx->haveCred = 1;
    }
    return ret;
}

static int transport_failed(int ret)
{
    return (ret == WOLFFDO_E_NET) || (ret == WOLFFDO_E_HTTP);
}

static int dev_key(WOLFFDO_CTX* ctx)
{
    int ret = WOLFFDO_SUCCESS;

    if (!ctx->devKeyInit) {
        ret = wolfFDO_DevKeyInit(&ctx->devKey,
                                 (ctx->cfg->sgType != 0) ? ctx->cfg->sgType
                                                         : WOLFFDO_SG_TYPE,
                                 ctx->cfg->key, ctx->cfg->keyCtx);
        ctx->devKeyInit = (ret == WOLFFDO_SUCCESS);
    }
    return ret;
}

static void to2_release(WOLFFDO_CTX* ctx)
{
    if (ctx->to2Active) {
        wolfFDO_To2Free(&ctx->to2);
        ctx->to2Active = 0;
    }
}

int wolfFDO_Init_ex(WOLFFDO_CTX* ctx, const WOLFFDO_CONFIG* cfg,
                    size_t ctxSz, uint32_t buildId)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    size_t sz = 0u;
    uint8_t* scratch;

    if ((ctxSz != sizeof(WOLFFDO_CTX)) || (buildId != WOLFFDO_BUILD_ID)) {
        ret = WOLFFDO_E_BUILD;
    }
    else if ((ctx != NULL) && (cfg != NULL) && (cfg->net != NULL) &&
        (cfg->key != NULL) && (cfg->rng != NULL) && (cfg->buf != NULL) &&
        ((cfg->moduleCount == 0u) || (cfg->modules != NULL))) {
        memset(ctx, 0, sizeof(*ctx));
        ctx->cfg = cfg;
        ret = wolfFDO_HttpInit(&ctx->http, cfg->net, cfg->netCtx);
        if ((ret == WOLFFDO_SUCCESS) && (cfg->timeoutMs > 0u)) {
            ctx->http.timeoutMs = cfg->timeoutMs;
        }
        if ((ret == WOLFFDO_SUCCESS) && (cfg->cred != NULL)) {
            scratch = cred_scratch(cfg, &sz);
            ret = wolfFDO_CredLoad(cfg->cred, cfg->credCtx, &ctx->cred,
                                   scratch, sz);
            WOLFFDO_LOG("credential load", 0, ret);
            ctx->haveCred = (ret == WOLFFDO_SUCCESS);
            /* an unreadable store is an error; an empty one is a new device */
            if (ret == WOLFFDO_E_NOT_FOUND) {
                ret = WOLFFDO_SUCCESS;
            }
        }
    }
    return ret;
}

void wolfFDO_Free(WOLFFDO_CTX* ctx)
{
    if (ctx != NULL) {
        to2_release(ctx);
        if (ctx->devKeyInit) {
            wc_CoseKey_Free(&ctx->devKey);
            ctx->devKeyInit = 0;
        }
        wolfFDO_HttpReset(&ctx->http);
        wolfFDO_Zero(&ctx->cred, sizeof(ctx->cred));
        wolfFDO_Zero(&ctx->to2, sizeof(ctx->to2));
        /* the buffer held decrypted ServiceInfo */
        if ((ctx->cfg != NULL) && (ctx->cfg->buf != NULL)) {
            wolfFDO_Zero(ctx->cfg->buf, ctx->cfg->bufSz);
        }
        ctx->haveCred = 0;
    }
}

int wolfFDO_SetCredential(WOLFFDO_CTX* ctx, const WOLFFDO_CRED* cred)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((ctx != NULL) && (cred != NULL) &&
        ((cred->hmacType == WOLFFDO_HMAC_SHA256) ||
         (cred->hmacType == WOLFFDO_HMAC_SHA384)) &&
        (cred->deviceInfoLen <= WOLFFDO_MAX_DEVINFO_SZ) &&
        (cred->rvInfoLen <= WOLFFDO_MAX_RVINFO_SZ) &&
        (cred->hmacRefLen <= WOLFFDO_MAX_HMACREF_SZ) &&
        (cred->pubKeyHash.len <= sizeof(cred->pubKeyHash.val))) {
        memcpy(&ctx->cred, cred, sizeof(ctx->cred));
        ctx->haveCred = 1;
        ctx->to1dLen = 0u;
        ctx->bypass = 0;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}

const WOLFFDO_CRED* wolfFDO_GetCredential(const WOLFFDO_CTX* ctx)
{
    return ((ctx != NULL) && ctx->haveCred) ? &ctx->cred : NULL;
}

const WOLFFDO_ERRMSG* wolfFDO_GetPeerError(const WOLFFDO_CTX* ctx)
{
    return (ctx != NULL) ? &ctx->em : NULL;
}

int wolfFDO_DI(WOLFFDO_CTX* ctx, const char* host, uint16_t port, int tls,
               const uint8_t* mfgInfo, size_t mfgInfoLen)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    const WOLFFDO_CONFIG* cfg;
    WOLFFDO_DI_PARAMS p;

    if ((ctx != NULL) && (ctx->cfg != NULL) && (host != NULL)) {
        cfg = ctx->cfg;
        ret = set_server(ctx, host, port, tls);
        if (ret == WOLFFDO_SUCCESS) {
            memset(&p, 0, sizeof(p));
            p.capFlags = cfg->capFlags;
            p.capFlagsLen = cfg->capFlagsLen;
            p.mfgInfo = mfgInfo;
            p.mfgInfoLen = mfgInfoLen;
            p.hmacType = cfg->hmacType;
            p.protVer = cfg->protVer;
            ctx->haveCred = 0;
            ret = wolfFDO_DiRun(&ctx->http, &p, cfg->key, cfg->keyCtx,
                                &ctx->cred, cfg->buf, cfg->bufSz, &ctx->em);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = adopt_cred(ctx, &ctx->cred);
        }
        wolfFDO_HttpReset(&ctx->http);
    }
    return ret;
}

/* An RVDelaysec pause, bounded. */
static void rv_wait(WOLFFDO_CTX* ctx, uint32_t sec)
{
    if ((sec > 0u) && (ctx->cfg->delayMs != NULL)) {
        if (sec > WOLFFDO_MAX_RV_DELAY_SEC) {
            sec = WOLFFDO_MAX_RV_DELAY_SEC;
        }
        (void)ctx->cfg->delayMs(ctx->cfg->delayCtx, 1000u * sec);
    }
}

/* A credential whose Owner disabled FDO runs nothing. */
static int cred_usable(const WOLFFDO_CTX* ctx)
{
    int ret = WOLFFDO_E_NOT_FOUND;

    if (ctx->haveCred) {
        ret = ctx->cred.active ? WOLFFDO_SUCCESS : WOLFFDO_E_INACTIVE;
    }
    return ret;
}

static int to1_at(WOLFFDO_CTX* ctx, const char* host, uint16_t port, int tls,
                  const WOLFFDO_HASH* svCertHash)
{
    const WOLFFDO_CONFIG* cfg = ctx->cfg;
    WOLFFDO_TO1_PARAMS p;
    int ret;

    ret = set_server(ctx, host, port, tls);
    if (ret == WOLFFDO_SUCCESS) {
        wolfFDO_HttpSetServerCertHash(&ctx->http, svCertHash);
        ret = dev_key(ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        memset(&p, 0, sizeof(p));
        p.capFlags = cfg->capFlags;
        p.capFlagsLen = cfg->capFlagsLen;
        p.sgType = cfg->sgType;
        p.protVer = ctx->cred.protVer;
        ret = wolfFDO_To1Run(&ctx->http, &p, &ctx->cred, &ctx->devKey,
                             cfg->rng, cfg->buf, cfg->bufSz, ctx->to1d,
                             sizeof(ctx->to1d), &ctx->to1dLen, &ctx->em);
    }
    wolfFDO_HttpReset(&ctx->http);
    return ret;
}

/* TO1 at one directive: the DNS name, then the IP address it also names
 * when the name could not be used. */
static int to1_directive(WOLFFDO_CTX* ctx, const WOLFFDO_RV_TARGET* t)
{
    WOLFFDO_RV_TARGET ipOnly;
    int ret;

    ctx->svCertHash = t->svCertHash;
    ret = wolfFDO_RvTargetHost(t, ctx->host, sizeof(ctx->host));
    if (ret == WOLFFDO_SUCCESS) {
        ret = to1_at(ctx, ctx->host, t->port, wolfFDO_RvTargetIsTls(t),
                     t->haveSvCertHash ? &ctx->svCertHash : NULL);
    }
    if (transport_failed(ret) && (t->dns != NULL) && (t->ip != NULL)) {
        ipOnly = *t;
        ipOnly.dns = NULL;
        ipOnly.dnsLen = 0u;
        ret = wolfFDO_RvTargetHost(&ipOnly, ctx->host, sizeof(ctx->host));
        if (ret == WOLFFDO_SUCCESS) {
            ret = to1_at(ctx, ctx->host, t->port, wolfFDO_RvTargetIsTls(t),
                         t->haveSvCertHash ? &ctx->svCertHash : NULL);
        }
    }
    return ret;
}

int wolfFDO_TO1(WOLFFDO_CTX* ctx, const char* host, uint16_t port, int tls)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFFDO_RV_TARGET t;
    size_t idx = 0u;
    int more = 1;

    if ((ctx != NULL) && (ctx->cfg != NULL)) {
        ret = cred_usable(ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ctx->to1dLen = 0u;
        ctx->bypass = 0;
        if (host != NULL) {
            ret = to1_at(ctx, host, port, tls, NULL);
        }
        else {
            ret = WOLFFDO_E_NOT_FOUND;
            while (more && (wolfFDO_RvInfoNext(ctx->cred.rvInfo,
                                               ctx->cred.rvInfoLen, &idx,
                                               &t) == WOLFFDO_SUCCESS)) {
                if ((t.dns == NULL) && (t.ip == NULL)) {
                    /* a pause directive */
                    rv_wait(ctx, t.delaySec);
                }
                else if (t.bypass) {
                    ret = wolfFDO_RvTargetHost(&t, ctx->bypassHost,
                                               sizeof(ctx->bypassHost));
                    if (ret == WOLFFDO_SUCCESS) {
                        ctx->bypassPort = t.port;
                        ctx->bypassTls = wolfFDO_RvTargetIsTls(&t);
                        ctx->bypass = 1;
                        more = 0;
                    }
                }
                else {
                    ret = to1_directive(ctx, &t);
                    more = transport_failed(ret);
                    /* the directive's own pause follows a failed attempt */
                    if (more) {
                        rv_wait(ctx, t.delaySec);
                    }
                }
            }
        }
    }
    return ret;
}

static int to2_at(WOLFFDO_CTX* ctx, const char* host, uint16_t port, int tls)
{
    int ret;

    to2_release(ctx);
    ret = set_server(ctx, host, port, tls);
    if (ret == WOLFFDO_SUCCESS) {
        ret = dev_key(ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ret = wolfFDO_To2Init(&ctx->to2, &ctx->http, ctx->cfg, &ctx->devKey,
                              &ctx->cred, ctx->bypass ? NULL : ctx->to1d,
                              ctx->bypass ? 0u : ctx->to1dLen, &ctx->em);
    }
    if (ret == WOLFFDO_SUCCESS) {
        ctx->to2Active = 1;
        ret = wolfFDO_To2Run(&ctx->to2);
        wolfFDO_To2ModulesEnd(&ctx->to2);
        if (ret != WOLFFDO_SUCCESS) {
            ctx->to2.disposition = 0;
        }
    }
    if ((ret == WOLFFDO_SUCCESS) &&
        (ctx->to2.disposition == WOLFFDO_DISP_RESALE)) {
        ret = adopt_cred(ctx, &ctx->to2.newCred);
    }
    else if ((ret == WOLFFDO_SUCCESS) &&
             (ctx->to2.disposition == WOLFFDO_DISP_DISABLE)) {
        /* DCActive false: FDO is over on this device until it is
         * re-initialized out of band */
        ctx->cred.active = 0;
        ret = adopt_cred(ctx, &ctx->cred);
    }
    wolfFDO_HttpReset(&ctx->http);
    return ret;
}

int wolfFDO_TO2(WOLFFDO_CTX* ctx, const char* host, uint16_t port, int tls)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    WOLFFDO_TO1D blob;
    size_t i;
    int more;

    if ((ctx != NULL) && (ctx->cfg != NULL) && (ctx->cfg->devmod != NULL)) {
        ret = cred_usable(ctx);
    }
    if (ret == WOLFFDO_SUCCESS) {
        if (host != NULL) {
            ret = to2_at(ctx, host, port, tls);
        }
        else if (ctx->bypass) {
            ret = to2_at(ctx, ctx->bypassHost, ctx->bypassPort, ctx->bypassTls);
        }
        else if (ctx->to1dLen == 0u) {
            ret = WOLFFDO_E_NOT_FOUND;
        }
        else {
            ret = wolfFDO_To1dDecode(ctx->to1d, ctx->to1dLen, &blob);
            more = (ret == WOLFFDO_SUCCESS);
            for (i = 0u; more && (i < blob.count); i++) {
                uint8_t prot = blob.addr[i].protocol;
                /* only HTTP and HTTPS are spoken */
                if ((prot != WOLFFDO_PROT_HTTP) &&
                    (prot != WOLFFDO_PROT_HTTPS) &&
                    (prot != WOLFFDO_PROT_TLS)) {
                    ret = WOLFFDO_E_UNSUPPORTED;
                    continue;
                }
                ret = wolfFDO_RvTo2AddrHost(&blob.addr[i], ctx->host,
                                            sizeof(ctx->host));
                /* an address that cannot be used or reached is not the
                 * last word; a protocol failure is */
                if (ret == WOLFFDO_SUCCESS) {
                    ret = to2_at(ctx, ctx->host, blob.addr[i].port,
                                 prot != WOLFFDO_PROT_HTTP);
                    more = transport_failed(ret);
                }
                else {
                    more = (ret == WOLFFDO_E_NOT_FOUND);
                }
            }
        }
    }
    return ret;
}

/* The pause between onboarding attempts: the configured one, else the
 * specification's 120 s moved by a random amount of up to 30 s. */
static void retry_wait(WOLFFDO_CTX* ctx)
{
    uint32_t ms = ctx->cfg->retryDelayMs;
    uint32_t r = 0u;

    if (ctx->cfg->delayMs == NULL) {
        return;
    }
    if (ms == 0u) {
        (void)wc_RNG_GenerateBlock(ctx->cfg->rng, (uint8_t*)&r, sizeof(r));
        ms = 1000u * (WOLFFDO_RV_RETRY_DELAY_SEC - WOLFFDO_RV_RETRY_JITTER_SEC)
           + (r % (1000u * (2u * WOLFFDO_RV_RETRY_JITTER_SEC) + 1u));
    }
    (void)ctx->cfg->delayMs(ctx->cfg->delayCtx, ms);
}

int wolfFDO_Onboard(WOLFFDO_CTX* ctx)
{
    int ret = WOLFFDO_E_INVALID_ARG;
    unsigned attempt = 0u;
    int again = 1;
    int hookFailed;

    while (again && (ctx != NULL) && (ctx->cfg != NULL)) {
        hookFailed = 0;
        ret = wolfFDO_TO1(ctx, NULL, 0u, 0);
        if ((ret == WOLFFDO_SUCCESS) && (ctx->cfg->afterTo1 != NULL)) {
            ret = ctx->cfg->afterTo1(ctx->cfg->afterTo1Ctx, ctx);
            hookFailed = (ret != WOLFFDO_SUCCESS);
        }
        if (ret == WOLFFDO_SUCCESS) {
            ret = wolfFDO_TO2(ctx, NULL, 0u, 0);
        }
        again = !hookFailed && transport_failed(ret) &&
                (attempt < ctx->cfg->retries);
        if (again) {
            attempt++;
            retry_wait(ctx);
        }
    }
    return ret;
}

int wolfFDO_GetDisposition(const WOLFFDO_CTX* ctx)
{
    return ((ctx != NULL) && ctx->to2Active) ? ctx->to2.disposition : 0;
}

int wolfFDO_GetKexSuite(const WOLFFDO_CTX* ctx)
{
    return ((ctx != NULL) && ctx->to2Active) ? ctx->to2.kexSuite : 0;
}
