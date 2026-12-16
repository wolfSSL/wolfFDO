/* sink_efi_image.h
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

/* Download sink that loads a delivered UEFI image from memory. */

#ifndef WOLFFDO_PORT_SINK_EFI_IMAGE_H
#define WOLFFDO_PORT_SINK_EFI_IMAGE_H

#include <efi.h>
#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief Download sink for a UEFI image delivered whole (fdo.bmo with an
    announced size).

    begin allocates one run of pages for the announced length and refuses
    an unknown length or one above maxSz; write appends; end, once wolfFDO
    has checked the length and hash, hands the buffer to LoadImage, which
    verifies the image under Secure Boot, and frees it. The image is not
    started: the application calls wolfFDO_SinkEfiImageStart after
    onboarding has finished and fdo.bmo reports the image ready, or
    wolfFDO_SinkEfiImageFree to drop it. The image is loaded from memory
    with no device path, so its loaded image protocol names no source
    volume: an image that reads companion files has to find them itself.
*/
typedef struct WOLFFDO_SINK_EFI_IMAGE {
    /*! \cond PRIVATE */
    EFI_BOOT_SERVICES*   bs;
    EFI_HANDLE           parent;
    EFI_PHYSICAL_ADDRESS buf;
    UINTN                pages;
    uint32_t             size;
    uint32_t             written;
    int                  unsure;
    /*! \endcond */
    uint32_t             maxSz;  /*!< largest image accepted */
    EFI_HANDLE           loaded; /*!< the loaded image, or NULL */
    EFI_STATUS           lastStatus; /*!< status of the last firmware call
                                      *   that failed */
} WOLFFDO_SINK_EFI_IMAGE;

/*!
    \ingroup wolfFDO_Port
    \brief The image sink callbacks, with a WOLFFDO_SINK_EFI_IMAGE as
    context.
*/
extern const WOLFFDO_DL_SINK wolfFDO_SinkEfiImage;

/*!
    \ingroup wolfFDO_Port
    \brief Set up an image sink.

    \param s the sink state
    \param parent the application's image handle, the parent of the loaded
    image
    \param bs the boot services table
    \param maxSz the largest image to accept, in bytes, not 0

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when an argument is NULL or maxSz is 0
*/
WOLFFDO_API int wolfFDO_SinkEfiImageInit(WOLFFDO_SINK_EFI_IMAGE* s,
                                         EFI_HANDLE parent,
                                         EFI_BOOT_SERVICES* bs,
                                         uint32_t maxSz);

/*!
    \ingroup wolfFDO_Port
    \brief Start the loaded image. Returns only when the image exits.

    \param s the sink state
    \param status receives the image's exit status, when not NULL

    \return WOLFFDO_SUCCESS when the image ran and returned
    \return WOLFFDO_E_NOT_FOUND when no image is loaded
    \return WOLFFDO_E_STORAGE when the firmware refuses to start it, or
    after a refusal it could not tell from an exit
*/
WOLFFDO_API int wolfFDO_SinkEfiImageStart(WOLFFDO_SINK_EFI_IMAGE* s,
                                          EFI_STATUS* status);

/*!
    \ingroup wolfFDO_Port
    \brief Unload an image that will not be started, and free any buffer
    still held. A handle left by a refusal that could not be told from an
    exit is unloaded only if it still names the image this sink loaded.

    \param s the sink state
*/
WOLFFDO_API void wolfFDO_SinkEfiImageFree(WOLFFDO_SINK_EFI_IMAGE* s);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_SINK_EFI_IMAGE_H */
