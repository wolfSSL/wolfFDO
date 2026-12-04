/* cred_file.h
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

#ifndef WOLFFDO_PORT_CRED_FILE_H
#define WOLFFDO_PORT_CRED_FILE_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*! \addtogroup wolfFDO_Port
    @{ */
#ifndef WOLFFDO_CRED_FILE_PATH_SZ
    #define WOLFFDO_CRED_FILE_PATH_SZ 256 /*!< longest slot file path, NUL
                                           * included */
#endif
/*! @} */

/*!
    \ingroup wolfFDO_Port
    \brief Two-slot credential store as the files base.a and base.b.
*/
typedef struct WOLFFDO_CRED_FILE {
    /*! \cond PRIVATE */
    const char* base;
    /*! \endcond */
} WOLFFDO_CRED_FILE;

/*!
    \ingroup wolfFDO_Port
    \brief The file store callbacks, with a WOLFFDO_CRED_FILE as context.
*/
extern const WOLFFDO_CRED_CB wolfFDO_CredFile;

/*!
    \ingroup wolfFDO_Port
    \brief Set up a file credential store.

    \param f the store state
    \param base the path the slot files are named after, kept by pointer;
    it must outlive the store and be shorter than
    WOLFFDO_CRED_FILE_PATH_SZ - 3

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when f or base is NULL or base is too long

    \sa wolfFDO_CredLoad
    \sa wolfFDO_CredStore
*/
WOLFFDO_API int wolfFDO_CredFileInit(WOLFFDO_CRED_FILE* f, const char* base);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CRED_FILE_H */
