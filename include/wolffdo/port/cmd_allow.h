/* cmd_allow.h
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

#ifndef WOLFFDO_PORT_CMD_ALLOW_H
#define WOLFFDO_PORT_CMD_ALLOW_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief fdo.command runner that starts only the commands on an allow-list.

    Commands whose name is on the list are handed to another runner;
    anything else fails to start, which the module reports as exit code 127
    (and ends TO2 unless the Owner set may_fail). Names are compared
    exactly, so list the form the Owner sends, a bare name or an absolute
    path.
*/
typedef struct WOLFFDO_CMD_ALLOW {
    /*! \cond PRIVATE */
    const WOLFFDO_CMD_RUNNER* inner;
    void*                     innerCtx;
    const char* const*        allowed;
    size_t                    count;
    /*! \endcond */
} WOLFFDO_CMD_ALLOW;

/*!
    \ingroup wolfFDO_Port
    \brief The allow-list runner callbacks, with a WOLFFDO_CMD_ALLOW as
    context.
*/
extern const WOLFFDO_CMD_RUNNER wolfFDO_CmdAllow;

/*!
    \ingroup wolfFDO_Port
    \brief Set up an allow-list in front of another fdo.command runner.

    \param a the allow-list state to fill
    \param inner the runner that starts the allowed commands, kept by
    pointer; it must outlive the allow-list
    \param innerCtx the context passed to inner
    \param allowed the command names allowed, kept by pointer; it must
    outlive the allow-list (NULL when count is 0)
    \param count the number of names in allowed

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when a or inner is NULL, inner lacks a
    callback, or allowed is NULL with a non-zero count

    \sa wolfFDO_CommandInit
    \sa wolfFDO_CmdPosixInit
*/
WOLFFDO_API int wolfFDO_CmdAllowInit(WOLFFDO_CMD_ALLOW* a,
                                     const WOLFFDO_CMD_RUNNER* inner,
                                     void* innerCtx,
                                     const char* const* allowed,
                                     size_t count);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CMD_ALLOW_H */
