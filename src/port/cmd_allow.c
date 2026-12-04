/* cmd_allow.c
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
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cmd_allow.h>

static int allow_start(void* ctx, const char* const* argv)
{
    WOLFFDO_CMD_ALLOW* a = (WOLFFDO_CMD_ALLOW*)ctx;
    size_t i;

    if ((a == NULL) || (argv == NULL) || (argv[0] == NULL)) {
        return -1;
    }
    for (i = 0u; i < a->count; i++) {
        if (strcmp(argv[0], a->allowed[i]) == 0) {
            return a->inner->start(a->innerCtx, argv);
        }
    }
    return -1;
}

static int allow_poll(void* ctx, uint8_t* out, size_t outSz, size_t* outLen,
                      uint8_t* err, size_t errSz, size_t* errLen,
                      int* exitCode, int* done)
{
    WOLFFDO_CMD_ALLOW* a = (WOLFFDO_CMD_ALLOW*)ctx;

    return a->inner->poll(a->innerCtx, out, outSz, outLen, err, errSz, errLen,
                          exitCode, done);
}

static int allow_stop(void* ctx)
{
    WOLFFDO_CMD_ALLOW* a = (WOLFFDO_CMD_ALLOW*)ctx;

    return a->inner->stop(a->innerCtx);
}

const WOLFFDO_CMD_RUNNER wolfFDO_CmdAllow = { allow_start, allow_poll,
                                              allow_stop };

int wolfFDO_CmdAllowInit(WOLFFDO_CMD_ALLOW* a, const WOLFFDO_CMD_RUNNER* inner,
                         void* innerCtx, const char* const* allowed,
                         size_t count)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((a != NULL) && (inner != NULL) && (inner->start != NULL) &&
        (inner->poll != NULL) && (inner->stop != NULL) &&
        ((allowed != NULL) || (count == 0u))) {
        a->inner = inner;
        a->innerCtx = innerCtx;
        a->allowed = allowed;
        a->count = count;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
