/* cred_efivar.h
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

/* Credential store in two non-volatile UEFI variables. */

#ifndef WOLFFDO_PORT_CRED_EFIVAR_H
#define WOLFFDO_PORT_CRED_EFIVAR_H

#include <efi.h>
#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Two-slot credential store in UEFI variables.

    Slot 0 and slot 1 are the variables WolfFdoCredA and WolfFdoCredB under
    the vendor GUID given at init, non-volatile and boot-services only, so
    an operating system cannot read them through the runtime services.
    They are not protected from another UEFI application or from anyone
    with access to the variable store: this is a store for development
    and test, not for a device whose credential must stay secret.
*/
typedef struct WOLFFDO_CRED_EFIVAR {
    /*! \cond PRIVATE */
    EFI_RUNTIME_SERVICES* rt;
    EFI_GUID              vendor;
    /*! \endcond */
} WOLFFDO_CRED_EFIVAR;

/*!
    \ingroup wolfFDO_Port
    \brief The UEFI variable store callbacks, with a WOLFFDO_CRED_EFIVAR as
    context.
*/
extern const WOLFFDO_CRED_CB wolfFDO_CredEfiVar;

/*!
    \ingroup wolfFDO_Port
    \brief Set up a UEFI variable credential store.

    \param c the store state
    \param rt the runtime services table
    \param vendor the vendor GUID of the two variables, copied

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when an argument is NULL
*/
WOLFFDO_API int wolfFDO_CredEfiVarInit(WOLFFDO_CRED_EFIVAR* c,
                                       EFI_RUNTIME_SERVICES* rt,
                                       const EFI_GUID* vendor);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CRED_EFIVAR_H */
