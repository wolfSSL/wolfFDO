/* net_efi_tcp4.c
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

#include <string.h>

#include <efi.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_efi_tcp4.h>

static EFI_GUID tcp4SbGuid = EFI_TCP4_SERVICE_BINDING_PROTOCOL;
static EFI_GUID tcp4Guid = EFI_TCP4_PROTOCOL;

#define CANCEL_WAIT_MS 2000u
#define CLOSE_WAIT_MS  2000u
#define CONFIG_STEP_MS 100u

static int fail(WOLFFDO_NET_EFI_TCP4* n, int op, EFI_STATUS st)
{
    n->lastOp = op;
    n->lastStatus = st;
    return -1;
}

static int parse_ip4(const char* s, EFI_IPv4_ADDRESS* ip)
{
    unsigned int v = 0u;
    int part = 0;
    int digits = 0;

    for (;; s++) {
        if ((*s >= '0') && (*s <= '9')) {
            v = v * 10u + (unsigned int)(*s - '0');
            digits++;
            if ((v > 255u) || (digits > 3)) {
                return -1;
            }
        }
        else if (((*s == '.') || (*s == '\0')) && (digits > 0) &&
                 (part < 4)) {
            ip->Addr[part++] = (UINT8)v;
            v = 0u;
            digits = 0;
            if (*s == '\0') {
                break;
            }
        }
        else {
            return -1;
        }
    }
    return (part == 4) ? 0 : -1;
}

/* the completion events are EVT_NOTIFY_SIGNAL, as EFI_TCP4 requires, and
 * their notify function only marks the request done */
static VOID EFIAPI tcp_notify(EFI_EVENT ev, VOID* ctx)
{
    (void)ev;
    *(volatile int*)ctx = 1;
}

/* poll the request until it completes or ms pass; on a timeout cancel it
 * (Close cannot be), then reset the instance, which aborts every pending
 * token, waiting each time, so the firmware is done with the token and its
 * buffers before they are reused */
static EFI_STATUS tcp_wait(WOLFFDO_NET_EFI_TCP4* n,
                           EFI_TCP4_COMPLETION_TOKEN* tok,
                           volatile int* done, uint32_t ms, int canCancel)
{
    EFI_TCP4* tcp = (EFI_TCP4*)n->tcp;
    EFI_STATUS st;
    int pass;

    for (pass = canCancel ? 0 : 1; pass < 3; pass++) {
        st = n->bs->SetTimer(n->timer, TimerRelative, (UINT64)ms * 10000u);
        if (EFI_ERROR(st)) {
            /* no way to wait: reset now, which completes the token */
            (void)tcp->Configure(tcp, NULL);
            if (!*done) {
                n->broken = 1;
                n->pend = done;
            }
            return st;
        }
        for (;;) {
            (void)tcp->Poll(tcp);
            if (*done) {
                st = EFI_SUCCESS;
                break;
            }
            if (n->bs->CheckEvent(n->timer) == EFI_SUCCESS) {
                st = EFI_TIMEOUT;
                break;
            }
        }
        (void)n->bs->SetTimer(n->timer, TimerCancel, 0u);
        /* a timer that fired with the completion stays signaled: clear it
         * so the next request gets its full timeout */
        (void)n->bs->CheckEvent(n->timer);
        /* a request that succeeded as the cancel was issued keeps its
         * data; anything else after the timer fired, a FIN included, is a
         * timeout, never an end of stream that would resend a request */
        if (st == EFI_SUCCESS) {
            if (pass == (canCancel ? 0 : 1)) {
                return tok->Status;
            }
            return ((pass == 1) && (tok->Status == EFI_SUCCESS)) ?
                   EFI_SUCCESS : EFI_TIMEOUT;
        }
        if (pass == 0) {
            (void)tcp->Cancel(tcp, tok);
        }
        else if (pass == 1) {
            (void)tcp->Configure(tcp, NULL);
        }
        ms = CANCEL_WAIT_MS;
    }
    /* never completed: the token and its buffers stay the firmware's */
    n->broken = 1;
    n->pend = done;
    return EFI_TIMEOUT;
}

static void tcp_teardown(WOLFFDO_NET_EFI_TCP4* n)
{
    EFI_SERVICE_BINDING* sb = (EFI_SERVICE_BINDING*)n->sb;
    EFI_TCP4* tcp = (EFI_TCP4*)n->tcp;

    if (tcp != NULL) {
        /* resets the instance and aborts anything still queued */
        (void)tcp->Configure(tcp, NULL);
        (void)n->bs->CloseProtocol(n->child, &tcp4Guid, n->image, n->child);
        n->tcp = NULL;
    }
    /* a child that cannot be destroyed keeps its handle, and no new one
     * is made while it stands */
    if ((n->child != NULL) && !EFI_ERROR(sb->DestroyChild(sb, n->child))) {
        n->child = NULL;
    }
    if (n->timer != NULL) {
        (void)n->bs->CloseEvent(n->timer);
        n->timer = NULL;
    }
    if (n->connTok.CompletionToken.Event != NULL) {
        (void)n->bs->CloseEvent(n->connTok.CompletionToken.Event);
        n->connTok.CompletionToken.Event = NULL;
    }
    if (n->txTok.CompletionToken.Event != NULL) {
        (void)n->bs->CloseEvent(n->txTok.CompletionToken.Event);
        n->txTok.CompletionToken.Event = NULL;
    }
    if (n->rxTok.CompletionToken.Event != NULL) {
        (void)n->bs->CloseEvent(n->rxTok.CompletionToken.Event);
        n->rxTok.CompletionToken.Event = NULL;
    }
    if (n->closeTok.CompletionToken.Event != NULL) {
        (void)n->bs->CloseEvent(n->closeTok.CompletionToken.Event);
        n->closeTok.CompletionToken.Event = NULL;
    }
    n->rxHave = 0u;
    n->rxOff = 0u;
}

static EFI_STATUS find_service(WOLFFDO_NET_EFI_TCP4* n)
{
    EFI_HANDLE* handles = NULL;
    void* sb = NULL;
    UINTN count = 0u;
    UINTN i;
    EFI_STATUS st;
    int pass;

    for (pass = 0; pass < 2; pass++) {
        handles = NULL;
        st = n->bs->LocateHandleBuffer(ByProtocol, &tcp4SbGuid, NULL, &count,
                                       &handles);
        if (EFI_ERROR(st)) {
            handles = NULL;
        }
        else if (count > 0u) {
            n->sbHandle = handles[0];
            (void)n->bs->FreePool(handles);
            st = n->bs->HandleProtocol(n->sbHandle, &tcp4SbGuid, &sb);
            if (!EFI_ERROR(st)) {
                n->sb = sb;
            }
            return st;
        }
        if (handles != NULL) {
            (void)n->bs->FreePool(handles);
            handles = NULL;
        }
        if (pass == 0) {
            /* the network stack binds to a NIC only once something
             * connects its controller */
            st = n->bs->LocateHandleBuffer(AllHandles, NULL, NULL, &count,
                                           &handles);
            if (EFI_ERROR(st)) {
                return st;
            }
            for (i = 0u; i < count; i++) {
                (void)n->bs->ConnectController(handles[i], NULL, NULL, TRUE);
            }
            (void)n->bs->FreePool(handles);
            handles = NULL;
        }
    }
    return EFI_NOT_FOUND;
}

/* the outputs of a failed call are undefined: store a handle only once it
 * exists, so that teardown never releases one that was not made */
static EFI_STATUS new_event(WOLFFDO_NET_EFI_TCP4* n, UINT32 type,
                            EFI_EVENT* ev, volatile int* done)
{
    EFI_EVENT e = NULL;
    EFI_STATUS st;

    if (type == EVT_TIMER) {
        st = n->bs->CreateEvent(EVT_TIMER, 0, NULL, NULL, &e);
    }
    else {
        st = n->bs->CreateEvent(EVT_NOTIFY_SIGNAL, TPL_CALLBACK, tcp_notify,
                                (VOID*)done, &e);
    }
    if (!EFI_ERROR(st)) {
        *ev = e;
    }
    return st;
}

static int efi_connect(void* ctx, const char* host, uint16_t port, int tls,
                       const WOLFFDO_HASH* svCertHash)
{
    WOLFFDO_NET_EFI_TCP4* n = (WOLFFDO_NET_EFI_TCP4*)ctx;
    EFI_SERVICE_BINDING* sb;
    EFI_HANDLE child;
    EFI_TCP4* tcp;
    EFI_IPv4_ADDRESS ip;
    EFI_STATUS st;
    uint32_t waited = 0u;
    uint32_t step;

    (void)svCertHash;
    if ((n == NULL) || (host == NULL) || tls || n->broken) {
        return -1;
    }
    if (parse_ip4(host, &ip) != 0) {
        return fail(n, WOLFFDO_NET_EFI_OP_LOCATE, EFI_INVALID_PARAMETER);
    }
    tcp_teardown(n);
    if (n->child != NULL) {
        return fail(n, WOLFFDO_NET_EFI_OP_LOCATE, EFI_ACCESS_DENIED);
    }
    /* looked up for every connection: a controller stopped since the
     * last one takes its service binding with it */
    n->sb = NULL;
    st = find_service(n);
    if (EFI_ERROR(st)) {
        return fail(n, WOLFFDO_NET_EFI_OP_LOCATE, st);
    }
    sb = (EFI_SERVICE_BINDING*)n->sb;
    child = NULL;
    st = sb->CreateChild(sb, &child);
    if (!EFI_ERROR(st)) {
        n->child = child;
        st = n->bs->OpenProtocol(n->child, &tcp4Guid, &n->tcp, n->image,
                                 n->child, EFI_OPEN_PROTOCOL_GET_PROTOCOL);
    }
    if (EFI_ERROR(st)) {
        n->tcp = NULL;
        tcp_teardown(n);
        return fail(n, WOLFFDO_NET_EFI_OP_LOCATE, st);
    }
    tcp = (EFI_TCP4*)n->tcp;

    memset(&n->cfg, 0, sizeof(n->cfg));
    n->cfg.TimeToLive = 64u;
    n->cfg.AccessPoint.UseDefaultAddress = TRUE;
    n->cfg.AccessPoint.RemoteAddress = ip;
    n->cfg.AccessPoint.RemotePort = port;
    n->cfg.AccessPoint.ActiveFlag = TRUE;
    for (;;) {
        st = tcp->Configure(tcp, &n->cfg);
        if ((st != EFI_NO_MAPPING) || (waited >= n->configMs)) {
            break;
        }
        /* no address yet: DHCP is still running */
        step = n->configMs - waited;
        if (step > CONFIG_STEP_MS) {
            step = CONFIG_STEP_MS;
        }
        (void)n->bs->Stall((UINTN)step * 1000u);
        waited += step;
    }
    if (EFI_ERROR(st)) {
        tcp_teardown(n);
        return fail(n, WOLFFDO_NET_EFI_OP_CONFIG, st);
    }

    st = new_event(n, EVT_TIMER, &n->timer, NULL);
    if (!EFI_ERROR(st)) {
        st = new_event(n, EVT_NOTIFY_SIGNAL, &n->connTok.CompletionToken.Event,
                       &n->connDone);
    }
    if (!EFI_ERROR(st)) {
        st = new_event(n, EVT_NOTIFY_SIGNAL, &n->txTok.CompletionToken.Event,
                       &n->txDone);
    }
    if (!EFI_ERROR(st)) {
        st = new_event(n, EVT_NOTIFY_SIGNAL, &n->rxTok.CompletionToken.Event,
                       &n->rxDone);
    }
    if (!EFI_ERROR(st)) {
        st = new_event(n, EVT_NOTIFY_SIGNAL,
                       &n->closeTok.CompletionToken.Event, &n->closeDone);
    }
    if (!EFI_ERROR(st)) {
        n->connDone = 0;
        st = tcp->Connect(tcp, &n->connTok);
    }
    if (!EFI_ERROR(st)) {
        st = tcp_wait(n, &n->connTok.CompletionToken, &n->connDone,
                      n->connectMs, 1);
    }
    if (EFI_ERROR(st)) {
        if (!n->broken) {
            tcp_teardown(n);
        }
        return fail(n, WOLFFDO_NET_EFI_OP_CONNECT, st);
    }
    return 0;
}

static int efi_send(void* ctx, const uint8_t* buf, size_t sz)
{
    WOLFFDO_NET_EFI_TCP4* n = (WOLFFDO_NET_EFI_TCP4*)ctx;
    EFI_TCP4* tcp;
    EFI_STATUS st;
    size_t done = 0u;
    size_t chunk;

    if ((n == NULL) || (n->tcp == NULL) || n->broken ||
        ((buf == NULL) && (sz != 0u))) {
        return -1;
    }
    tcp = (EFI_TCP4*)n->tcp;
    while (done < sz) {
        chunk = sz - done;
        if (chunk > sizeof(n->txBuf)) {
            chunk = sizeof(n->txBuf);
        }
        memcpy(n->txBuf, buf + done, chunk);
        memset(&n->txData, 0, sizeof(n->txData));
        n->txData.Push = TRUE;
        n->txData.DataLength = (UINT32)chunk;
        n->txData.FragmentCount = 1u;
        n->txData.FragmentTable[0].FragmentLength = (UINT32)chunk;
        n->txData.FragmentTable[0].FragmentBuffer = n->txBuf;
        n->txTok.Packet.TxData = &n->txData;
        n->txDone = 0;
        st = tcp->Transmit(tcp, &n->txTok);
        if (!EFI_ERROR(st)) {
            st = tcp_wait(n, &n->txTok.CompletionToken, &n->txDone,
                          n->sendMs, 1);
        }
        if (EFI_ERROR(st)) {
            return fail(n, n->broken ? WOLFFDO_NET_EFI_OP_CANCEL
                                     : WOLFFDO_NET_EFI_OP_SEND, st);
        }
        done += chunk;
    }
    return 0;
}

static int efi_recv(void* ctx, uint8_t* buf, size_t sz, size_t* got,
                    uint32_t timeoutMs)
{
    WOLFFDO_NET_EFI_TCP4* n = (WOLFFDO_NET_EFI_TCP4*)ctx;
    EFI_TCP4* tcp;
    EFI_STATUS st;
    size_t take;

    if ((n == NULL) || (n->tcp == NULL) || n->broken || (buf == NULL) ||
        (got == NULL)) {
        return -1;
    }
    tcp = (EFI_TCP4*)n->tcp;
    if (n->rxOff >= n->rxHave) {
        memset(&n->rxData, 0, sizeof(n->rxData));
        n->rxData.DataLength = (UINT32)sizeof(n->rxBuf);
        n->rxData.FragmentCount = 1u;
        n->rxData.FragmentTable[0].FragmentLength = (UINT32)sizeof(n->rxBuf);
        n->rxData.FragmentTable[0].FragmentBuffer = n->rxBuf;
        n->rxTok.Packet.RxData = &n->rxData;
        n->rxDone = 0;
        st = tcp->Receive(tcp, &n->rxTok);
        if (!EFI_ERROR(st)) {
            st = tcp_wait(n, &n->rxTok.CompletionToken, &n->rxDone,
                          timeoutMs, 1);
        }
        /* a reset is an error, not an end of stream the HTTP layer may
         * answer by resending the request */
        if (st == EFI_CONNECTION_FIN) {
            *got = 0u;
            return 0;
        }
        if (EFI_ERROR(st)) {
            return fail(n, n->broken ? WOLFFDO_NET_EFI_OP_CANCEL
                                     : WOLFFDO_NET_EFI_OP_RECV, st);
        }
        if (n->rxData.DataLength > sizeof(n->rxBuf)) {
            return fail(n, WOLFFDO_NET_EFI_OP_RECV, EFI_BAD_BUFFER_SIZE);
        }
        n->rxHave = n->rxData.DataLength;
        n->rxOff = 0u;
    }
    take = n->rxHave - n->rxOff;
    if (take > sz) {
        take = sz;
    }
    memcpy(buf, n->rxBuf + n->rxOff, take);
    n->rxOff += take;
    *got = take;
    return 0;
}

static int efi_close(void* ctx)
{
    WOLFFDO_NET_EFI_TCP4* n = (WOLFFDO_NET_EFI_TCP4*)ctx;
    EFI_TCP4* tcp;
    EFI_STATUS st;

    if (n == NULL) {
        return -1;
    }
    if (n->broken) {
        /* a request the firmware never finished still points into this
         * context: leave the instance alone */
        return -1;
    }
    tcp = (EFI_TCP4*)n->tcp;
    if ((tcp != NULL) && (n->closeTok.CompletionToken.Event != NULL)) {
        n->closeTok.AbortOnClose = FALSE;
        n->closeDone = 0;
        st = tcp->Close(tcp, &n->closeTok);
        if (!EFI_ERROR(st)) {
            (void)tcp_wait(n, &n->closeTok.CompletionToken, &n->closeDone,
                           CLOSE_WAIT_MS, 0);
        }
    }
    if (!n->broken) {
        tcp_teardown(n);
    }
    return (n->broken || (n->child != NULL)) ? -1 : 0;
}

const WOLFFDO_NET_CB wolfFDO_NetEfiTcp4 = {
    efi_connect, efi_send, efi_recv, efi_close
};

int wolfFDO_NetEfiTcp4Init(WOLFFDO_NET_EFI_TCP4* n, EFI_HANDLE image,
                           EFI_BOOT_SERVICES* bs)
{
    if ((n == NULL) || (image == NULL) || (bs == NULL)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    memset(n, 0, sizeof(*n));
    n->bs = bs;
    n->image = image;
    n->configMs = 10000u;
    n->connectMs = 10000u;
    n->sendMs = 30000u;
    return WOLFFDO_SUCCESS;
}

int wolfFDO_NetEfiTcp4Busy(WOLFFDO_NET_EFI_TCP4* n)
{
    if ((n == NULL) || !n->broken) {
        return 0;
    }
    if (n->tcp != NULL) {
        (void)((EFI_TCP4*)n->tcp)->Poll((EFI_TCP4*)n->tcp);
    }
    if ((n->pend == NULL) || !*n->pend) {
        return 1;
    }
    /* the one request left outstanding has completed since: the firmware
     * is done with this state, so release the instance */
    n->broken = 0;
    n->pend = NULL;
    tcp_teardown(n);
    return 0;
}
