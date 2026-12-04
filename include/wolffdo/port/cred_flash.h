/* cred_flash.h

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

/* Credential store on two flash sectors, one per slot, through an erase
 * and write pair supplied by the port; reads are memory mapped. */

#ifndef WOLFFDO_PORT_CRED_FLASH_H
#define WOLFFDO_PORT_CRED_FLASH_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Flash operations for the flash credential store.

    Each returns 0 on success and non-zero on failure.
*/
typedef struct WOLFFDO_FLASH_OPS {
    /*! erase len bytes (one sector) at addr */
    int (*erase)(uint32_t addr, size_t len);
    /*! write len bytes to erased flash at addr */
    int (*write)(uint32_t addr, const uint8_t* data, size_t len);
    /*! read len bytes from addr, for flash that is not memory mapped (NULL
     *  reads the address directly) */
    int (*read)(uint32_t addr, uint8_t* buf, size_t len);
} WOLFFDO_FLASH_OPS;

/*!
    \ingroup wolfFDO_Port
    \brief Two-slot credential store in flash sectors.
*/
typedef struct WOLFFDO_CRED_FLASH {
    /*! \cond PRIVATE */
    const WOLFFDO_FLASH_OPS* ops;
    uint32_t slot[2];
    size_t   sectorSz;
    /*! \endcond */
} WOLFFDO_CRED_FLASH;

/*!
    \ingroup wolfFDO_Port
    \brief The flash store callbacks, with a WOLFFDO_CRED_FLASH as context.
*/
extern const WOLFFDO_CRED_CB wolfFDO_CredFlash;

/*!
    \ingroup wolfFDO_Port
    \brief Set up a flash credential store.

    The two slots are each one erase unit of sectorSz bytes (at least
    WOLFFDO_CRED_MAX_SZ, which bounds a credential image), in separate
    sectors so a torn write leaves the other slot intact.

    \param c the store state
    \param ops the flash operations, kept by pointer; erase and write are
    required
    \param slotA the address of slot 0
    \param slotB the address of slot 1
    \param sectorSz the erase unit of each slot

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when c or ops is NULL, ops lacks erase or
    write, or sectorSz is 0

    \sa wolfFDO_CredLoad
    \sa wolfFDO_CredStore
*/
WOLFFDO_API int wolfFDO_CredFlashInit(WOLFFDO_CRED_FLASH* c,
                                      const WOLFFDO_FLASH_OPS* ops,
                                      uint32_t slotA, uint32_t slotB,
                                      size_t sectorSz);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CRED_FLASH_H */
