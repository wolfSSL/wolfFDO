/* cred_flash.c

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
#include <wolffdo/port/cred_flash.h>

static int flash_read(void* ctx, int slot, uint8_t* buf, size_t sz,
                      size_t* len)
{
    WOLFFDO_CRED_FLASH* c = (WOLFFDO_CRED_FLASH*)ctx;
    size_t n;

    if ((c == NULL) || ((slot != 0) && (slot != 1)) || (buf == NULL) ||
        (len == NULL)) {
        return -1;
    }
    n = (sz < c->sectorSz) ? sz : c->sectorSz;
    if (c->ops->read != NULL) {
        if (c->ops->read(c->slot[slot], buf, n) != 0) {
            return -1;
        }
    }
    else {
        memcpy(buf, (const void*)(uintptr_t)c->slot[slot], n);
    }
    *len = n;
    return 0;
}

static int flash_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    WOLFFDO_CRED_FLASH* c = (WOLFFDO_CRED_FLASH*)ctx;

    if ((c == NULL) || ((slot != 0) && (slot != 1)) || (buf == NULL) ||
        (len > c->sectorSz)) {
        return -1;
    }
    if (c->ops->erase(c->slot[slot], c->sectorSz) != 0) {
        return -1;
    }
    return (c->ops->write(c->slot[slot], buf, len) == 0) ? 0 : -1;
}

static int flash_erase(void* ctx, int slot)
{
    WOLFFDO_CRED_FLASH* c = (WOLFFDO_CRED_FLASH*)ctx;

    if ((c == NULL) || ((slot != 0) && (slot != 1))) {
        return -1;
    }
    return (c->ops->erase(c->slot[slot], c->sectorSz) == 0) ? 0 : -1;
}

const WOLFFDO_CRED_CB wolfFDO_CredFlash = { flash_read, flash_write,
                                            flash_erase };

int wolfFDO_CredFlashInit(WOLFFDO_CRED_FLASH* c, const WOLFFDO_FLASH_OPS* ops,
                          uint32_t slotA, uint32_t slotB, size_t sectorSz)
{
    if ((c == NULL) || (ops == NULL) || (ops->erase == NULL) ||
        (ops->write == NULL) || (sectorSz == 0u)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    c->ops = ops;
    c->slot[0] = slotA;
    c->slot[1] = slotB;
    c->sectorSz = sectorSz;
    return WOLFFDO_SUCCESS;
}
