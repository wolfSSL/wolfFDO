/* cred_tpm.c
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
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_tpm.h>

#define NV_CHUNK_SZ 512u

static int nv_read(void* ctx, int slot, uint8_t* buf, size_t sz, size_t* len)
{
    WOLFFDO_CRED_TPM* c = (WOLFFDO_CRED_TPM*)ctx;
    WOLFTPM2_NV nv;
    word32 got;
    size_t off = 0u;
    int rc = -1;

    if ((c != NULL) && (c->dev != NULL) && ((slot == 0) || (slot == 1)) &&
        (buf != NULL) && (len != NULL)) {
        memset(&nv, 0, sizeof(nv));
        *len = 0u;
        rc = wolfTPM2_NVOpen(c->dev, &nv, c->nvIndex[slot], NULL, 0);
        /* TPM_RC_HANDLE with the handle number in bits 8-10: the index is
         * not defined, so the slot is empty rather than unreadable */
        if ((rc & 0xFF) == (int)TPM_RC_HANDLE) {
            c->lastRc = rc;
            return 0;
        }
        if ((rc == 0) && (sz > WOLFFDO_CRED_MAX_SZ)) {
            sz = WOLFFDO_CRED_MAX_SZ;
        }
        while ((rc == 0) && (off < sz)) {
            got = (word32)((sz - off) > NV_CHUNK_SZ ? NV_CHUNK_SZ : (sz - off));
            rc = wolfTPM2_NVReadAuth(c->dev, &nv, c->nvIndex[slot], buf + off,
                                     &got, (word32)off);
            if (rc == 0) {
                if (got == 0u) {
                    break;
                }
                off += got;
            }
        }
        if (rc == 0) {
            *len = off;
        }
        c->lastRc = rc;
    }
    return (rc == 0) ? 0 : -1;
}

static int nv_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    WOLFFDO_CRED_TPM* c = (WOLFFDO_CRED_TPM*)ctx;
    WOLFTPM2_NV nv;
    WOLFTPM2_HANDLE parent;
    word32 attr = 0u;
    size_t off = 0u;
    word32 n;
    int rc = -1;

    if ((c != NULL) && (c->dev != NULL) && ((slot == 0) || (slot == 1)) &&
        (buf != NULL) && (len <= WOLFFDO_CRED_MAX_SZ)) {
        memset(&nv, 0, sizeof(nv));
        memset(&parent, 0, sizeof(parent));
        parent.hndl = TPM_RH_OWNER;
        rc = wolfTPM2_NVOpen(c->dev, &nv, c->nvIndex[slot], NULL, 0);
        if (rc != 0) {
            rc = wolfTPM2_GetNvAttributesTemplate(TPM_RH_OWNER, &attr);
            if (rc == 0) {
                rc = wolfTPM2_NVCreateAuth(c->dev, &parent, &nv,
                                           c->nvIndex[slot], attr,
                                           WOLFFDO_CRED_MAX_SZ, NULL, 0);
            }
        }
        while ((rc == 0) && (off < len)) {
            n = (word32)((len - off) > NV_CHUNK_SZ ? NV_CHUNK_SZ : (len - off));
            rc = wolfTPM2_NVWriteAuth(c->dev, &nv, c->nvIndex[slot],
                                      (byte*)(buf + off), n, (word32)off);
            off += n;
        }
        c->lastRc = rc;
    }
    return (rc == 0) ? 0 : -1;
}

static int nv_erase(void* ctx, int slot)
{
    WOLFFDO_CRED_TPM* c = (WOLFFDO_CRED_TPM*)ctx;
    WOLFTPM2_HANDLE parent;
    int rc = -1;

    if ((c != NULL) && (c->dev != NULL) && ((slot == 0) || (slot == 1))) {
        memset(&parent, 0, sizeof(parent));
        parent.hndl = TPM_RH_OWNER;
        rc = wolfTPM2_NVDeleteAuth(c->dev, &parent, c->nvIndex[slot]);
        /* an index that does not exist is already erased; the response
         * code carries the handle number in bits 8-10 */
        if ((rc & 0xFF) == (int)TPM_RC_HANDLE) {
            rc = 0;
        }
        c->lastRc = rc;
    }
    return (rc == 0) ? 0 : -1;
}

const WOLFFDO_CRED_CB wolfFDO_CredTpm = { nv_read, nv_write, nv_erase };

int wolfFDO_CredTpmInit(WOLFFDO_CRED_TPM* c, WOLFTPM2_DEV* dev,
                        uint32_t nvIndexA, uint32_t nvIndexB)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((c != NULL) && (dev != NULL)) {
        c->dev = dev;
        c->nvIndex[0] = nvIndexA;
        c->nvIndex[1] = nvIndexB;
        c->lastRc = 0;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
