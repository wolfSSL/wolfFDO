/* cmd_posix.h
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

#ifndef WOLFFDO_PORT_CMD_POSIX_H
#define WOLFFDO_PORT_CMD_POSIX_H

#include <wolffdo/wolffdo.h>

#ifdef __cplusplus
extern "C" {
#endif

/*!
    \ingroup wolfFDO_Port
    \brief fdo.command runner for POSIX systems.

    fork and execvp with non-blocking pipes for stdout and stderr, polled
    once per ServiceInfo round. The exit code is the child's status, or 128
    plus the signal that ended it. Put a WOLFFDO_CMD_ALLOW in front of it.
*/
typedef struct WOLFFDO_CMD_POSIX {
    /*! \cond PRIVATE */
    int pid;
    int outFd;
    int errFd;
    int exited;
    int exitCode;
    /*! \endcond */
} WOLFFDO_CMD_POSIX;

/*!
    \ingroup wolfFDO_Port
    \brief The POSIX runner callbacks, with a WOLFFDO_CMD_POSIX as context.
*/
extern const WOLFFDO_CMD_RUNNER wolfFDO_CmdPosix;

/*!
    \ingroup wolfFDO_Port
    \brief Reset a POSIX runner before use.

    \param r the runner state

    \return WOLFFDO_SUCCESS on success
    \return WOLFFDO_E_INVALID_ARG when r is NULL

    \sa wolfFDO_CmdAllowInit
    \sa wolfFDO_CommandInit
*/
WOLFFDO_API int wolfFDO_CmdPosixInit(WOLFFDO_CMD_POSIX* r);

#ifdef __cplusplus
}
#endif

#endif /* WOLFFDO_PORT_CMD_POSIX_H */
