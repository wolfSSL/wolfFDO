/* cred_efivar.c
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
#include <wolffdo/port/cred_efivar.h>

#define EFIVAR_ATTR (EFI_VARIABLE_NON_VOLATILE | \
                     EFI_VARIABLE_BOOTSERVICE_ACCESS)

static CHAR16 slotA[] = L"WolfFdoCredA";
static CHAR16 slotB[] = L"WolfFdoCredB";

static CHAR16* slot_name(int slot)
{
    return (slot == 0) ? slotA : slotB;
}

static int efivar_read(void* ctx, int slot, uint8_t* buf, size_t sz,
                       size_t* len)
{
    WOLFFDO_CRED_EFIVAR* c = (WOLFFDO_CRED_EFIVAR*)ctx;
    UINT32 attr = 0u;
    UINTN n = sz;
    EFI_STATUS st;

    if ((c == NULL) || ((slot != 0) && (slot != 1)) || (buf == NULL) ||
        (len == NULL)) {
        return -1;
    }
    st = c->rt->GetVariable(slot_name(slot), &c->vendor, &attr, &n, buf);
    if (st == EFI_NOT_FOUND) {
        *len = 0u;
        return 0;
    }
    /* anything else under this name, larger than this build reads or of
     * other attributes, is never an empty slot, which would start DI over
     * a stored credential */
    if (EFI_ERROR(st) || (attr != EFIVAR_ATTR) || (n > sz)) {
        return -1;
    }
    *len = n;
    return 0;
}

static int efivar_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    WOLFFDO_CRED_EFIVAR* c = (WOLFFDO_CRED_EFIVAR*)ctx;
    EFI_STATUS st;

    if ((c == NULL) || ((slot != 0) && (slot != 1)) || (buf == NULL) ||
        (len == 0u)) {
        return -1;
    }
    st = c->rt->SetVariable(slot_name(slot), &c->vendor, EFIVAR_ATTR, len,
                            (void*)(uintptr_t)buf);
    return EFI_ERROR(st) ? -1 : 0;
}

static int efivar_erase(void* ctx, int slot)
{
    WOLFFDO_CRED_EFIVAR* c = (WOLFFDO_CRED_EFIVAR*)ctx;
    EFI_STATUS st;

    if ((c == NULL) || ((slot != 0) && (slot != 1))) {
        return -1;
    }
    st = c->rt->SetVariable(slot_name(slot), &c->vendor, EFIVAR_ATTR, 0u,
                            NULL);
    return (EFI_ERROR(st) && (st != EFI_NOT_FOUND)) ? -1 : 0;
}

const WOLFFDO_CRED_CB wolfFDO_CredEfiVar = { efivar_read, efivar_write,
                                             efivar_erase };

int wolfFDO_CredEfiVarInit(WOLFFDO_CRED_EFIVAR* c, EFI_RUNTIME_SERVICES* rt,
                           const EFI_GUID* vendor)
{
    if ((c == NULL) || (rt == NULL) || (vendor == NULL)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    c->rt = rt;
    memcpy(&c->vendor, vendor, sizeof(c->vendor));
    return WOLFFDO_SUCCESS;
}
