/* cred_file.c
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

#include <errno.h>
#include <stdio.h>
#include <string.h>

#include <wolffdo/wolffdo.h>
#include <wolffdo/port/cred_file.h>

static int slot_path(const WOLFFDO_CRED_FILE* f, int slot, char* out,
                     size_t outSz)
{
    int n = snprintf(out, outSz, "%s.%c", f->base, (slot == 0) ? 'a' : 'b');
    return ((n > 0) && ((size_t)n < outSz)) ? 0 : -1;
}

static int file_read(void* ctx, int slot, uint8_t* buf, size_t sz,
                     size_t* len)
{
    const WOLFFDO_CRED_FILE* f = (const WOLFFDO_CRED_FILE*)ctx;
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    FILE* fp;
    int ret = -1;

    if (slot_path(f, slot, path, sizeof(path)) == 0) {
        fp = fopen(path, "rb");
        if (fp != NULL) {
            *len = fread(buf, 1u, sz, fp);
            ret = ferror(fp) ? -1 : 0;
            fclose(fp);
        }
        else if (errno == ENOENT) {
            *len = 0u;
            ret = 0;
        }
    }
    return ret;
}

static int file_write(void* ctx, int slot, const uint8_t* buf, size_t len)
{
    const WOLFFDO_CRED_FILE* f = (const WOLFFDO_CRED_FILE*)ctx;
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    FILE* fp;
    int ret = -1;

    if (slot_path(f, slot, path, sizeof(path)) == 0) {
        fp = fopen(path, "wb");
        if (fp != NULL) {
            ret = (fwrite(buf, 1u, len, fp) == len) ? 0 : -1;
            if (fclose(fp) != 0) {
                ret = -1;
            }
        }
    }
    return ret;
}

static int file_erase(void* ctx, int slot)
{
    const WOLFFDO_CRED_FILE* f = (const WOLFFDO_CRED_FILE*)ctx;
    char path[WOLFFDO_CRED_FILE_PATH_SZ];
    int ret = -1;

    if (slot_path(f, slot, path, sizeof(path)) == 0) {
        ret = 0;
        if (remove(path) != 0) {
            FILE* fp = fopen(path, "rb");
            if (fp != NULL) {
                fclose(fp);
                ret = -1;
            }
        }
    }
    return ret;
}

const WOLFFDO_CRED_CB wolfFDO_CredFile = { file_read, file_write, file_erase };

int wolfFDO_CredFileInit(WOLFFDO_CRED_FILE* f, const char* base)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if ((f != NULL) && (base != NULL) &&
        (strlen(base) < (WOLFFDO_CRED_FILE_PATH_SZ - 3u))) {
        f->base = base;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
