/* pkgconfig_check.c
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

/* The smallest consumer of an installed wolfFDO: compiled and linked with
 * `pkg-config --cflags --libs wolffdo` alone. */

#include <stdio.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/net_posix.h>

int main(void)
{
    WOLFFDO_NET_POSIX net;

    wolfFDO_NetPosixInit(&net);
    printf("wolfFDO %s, context %u bytes, build id 0x%08x: %s\n",
           LIBWOLFFDO_VERSION_STRING, (unsigned)sizeof(WOLFFDO_CTX),
           (unsigned)WOLFFDO_BUILD_ID, wolfFDO_ErrorString(WOLFFDO_SUCCESS));
    return 0;
}
