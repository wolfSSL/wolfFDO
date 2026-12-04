/* sink_wolfboot.h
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

#ifndef WOLFFDO_PORT_SINK_WOLFBOOT_H
#define WOLFFDO_PORT_SINK_WOLFBOOT_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*! \addtogroup wolfFDO_Port
    @{ */
#ifndef WOLFFDO_SINK_PAGE_SZ
    #define WOLFFDO_SINK_PAGE_SZ 256 /*!< write unit of the wolfBoot sink */
#endif
/*! @} */

/*!
    \ingroup wolfFDO_Port
    \brief Download sink that stages a firmware image in the wolfBoot update
    partition.

    The image goes in through the HAL flash API and the update is requested
    when the download completed and verified and the image is newer than
    the running one. The partition is erased on the first chunk; writes are
    page sized and padded with the erased value, so the image may start on
    any boundary the HAL accepts. A download is refused while the running
    image is still in TESTING, and anything that is not a wolfBoot image is
    refused before flash is touched.
*/
typedef struct WOLFFDO_SINK_WOLFBOOT {
    /*! \cond PRIVATE */
    uintptr_t base;            /* update partition start */
    size_t    size;            /* update partition size */
    size_t    sector;          /* flash sector (erase) size */
    size_t    written;
    size_t    buffered;
    /*! \endcond */
    int       triggered;       /*!< update requested from wolfBoot */
    int       unconfirmed;     /*!< refused: the running image is in
                                * TESTING */
    uint32_t  stagedVersion;   /*!< version of the delivered image, 0 if
                                * none */
    /*! \cond PRIVATE */
    uint8_t   page[WOLFFDO_SINK_PAGE_SZ];
    /*! \endcond */
} WOLFFDO_SINK_WOLFBOOT;

/*!
    \ingroup wolfFDO_Port
    \brief The wolfBoot sink callbacks, with a WOLFFDO_SINK_WOLFBOOT as
    context.
*/
extern const WOLFFDO_DL_SINK wolfFDO_SinkWolfBoot;

/*!
    \ingroup wolfFDO_Port
    \brief Bind the sink to the update partition of the wolfBoot build it is
    linked against (WOLFBOOT_PARTITION_UPDATE_ADDRESS, and
    WOLFBOOT_PARTITION_UPDATE_SIZE when the build defines it, else
    WOLFBOOT_PARTITION_SIZE).

    \param s the sink state

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when s is NULL

    \sa wolfFDO_DownloadInit
    \sa wolfFDO_WgetInit
*/
WOLFFDO_API int wolfFDO_SinkWolfBootInit(WOLFFDO_SINK_WOLFBOOT* s);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_SINK_WOLFBOOT_H */
