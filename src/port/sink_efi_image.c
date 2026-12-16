/* sink_efi_image.c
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

#include <efi.h>
#include <wolffdo/wolffdo.h>
#include <wolffdo/port/sink_efi_image.h>

static EFI_GUID loadedImageGuid = EFI_LOADED_IMAGE_PROTOCOL_GUID;

static void release_buf(WOLFFDO_SINK_EFI_IMAGE* s)
{
    if (s->pages != 0u) {
        (void)s->bs->FreePages(s->buf, s->pages);
    }
    s->buf = 0u;
    s->pages = 0u;
    s->size = 0u;
    s->written = 0u;
}

static void drop_image(WOLFFDO_SINK_EFI_IMAGE* s);

static int img_begin(void* ctx, const char* name, size_t nameLen,
                     uint32_t length)
{
    WOLFFDO_SINK_EFI_IMAGE* s = (WOLFFDO_SINK_EFI_IMAGE*)ctx;
    EFI_STATUS st;

    (void)name;
    (void)nameLen;
    if (s == NULL) {
        return -1;
    }
    release_buf(s);
    /* only one whose size is known; fdo.bmo begins no second image while
     * one is ready, so one still loaded is left from an earlier session */
    if ((length == 0u) || (length > s->maxSz)) {
        return -1;
    }
    drop_image(s);
    s->pages = EFI_SIZE_TO_PAGES((UINTN)length);
    st = s->bs->AllocatePages(AllocateAnyPages, EfiLoaderData, s->pages,
                              &s->buf);
    if (EFI_ERROR(st)) {
        s->pages = 0u;
        s->lastStatus = st;
        return -1;
    }
    s->size = length;
    return 0;
}

static int img_write(void* ctx, const uint8_t* data, size_t len)
{
    WOLFFDO_SINK_EFI_IMAGE* s = (WOLFFDO_SINK_EFI_IMAGE*)ctx;

    if ((s == NULL) || (s->pages == 0u) || (data == NULL) ||
        (len > (size_t)(s->size - s->written))) {
        return -1;
    }
    memcpy((uint8_t*)(uintptr_t)s->buf + s->written, data, len);
    s->written += (uint32_t)len;
    return 0;
}

static int img_end(void* ctx, int ok)
{
    WOLFFDO_SINK_EFI_IMAGE* s = (WOLFFDO_SINK_EFI_IMAGE*)ctx;
    EFI_STATUS st;
    EFI_HANDLE h;
    int ret = 0;

    if (s == NULL) {
        return -1;
    }
    if (ok) {
        if ((s->pages == 0u) || (s->written != s->size)) {
            ret = -1;
        }
        else {
            /* LoadImage copies and relocates the image, and checks it
             * against db / dbx when Secure Boot is on */
            h = NULL;
            st = s->bs->LoadImage(FALSE, s->parent, NULL,
                                  (void*)(uintptr_t)s->buf, s->written, &h);
            if (!EFI_ERROR(st)) {
                s->loaded = h;
            }
            else {
                /* only a Secure Boot refusal returns a loaded image
                 * (UEFI 2.10 Section 7.4.1) */
                if ((st == EFI_SECURITY_VIOLATION) && (h != NULL)) {
                    (void)s->bs->UnloadImage(h);
                }
                s->lastStatus = st;
                ret = -1;
            }
        }
    }
    release_buf(s);
    return ret;
}

const WOLFFDO_DL_SINK wolfFDO_SinkEfiImage = { img_begin, img_write,
                                               img_end };

int wolfFDO_SinkEfiImageInit(WOLFFDO_SINK_EFI_IMAGE* s, EFI_HANDLE parent,
                             EFI_BOOT_SERVICES* bs, uint32_t maxSz)
{
    if ((s == NULL) || (parent == NULL) || (bs == NULL) || (maxSz == 0u)) {
        return WOLFFDO_E_INVALID_ARG;
    }
    memset(s, 0, sizeof(*s));
    s->bs = bs;
    s->parent = parent;
    s->maxSz = maxSz;
    return WOLFFDO_SUCCESS;
}

/* 1 still loaded, 0 gone, -1 unknown */
static int image_live(const WOLFFDO_SINK_EFI_IMAGE* s, EFI_HANDLE h)
{
    EFI_HANDLE* handles = NULL;
    void* p = NULL;
    UINTN count = 0u;
    UINTN i;
    int live = 0;

    if (EFI_ERROR(s->bs->LocateHandleBuffer(ByProtocol, &loadedImageGuid,
                                            NULL, &count, &handles))) {
        return -1;
    }
    for (i = 0u; (i < count) && !live; i++) {
        if (handles[i] == h) {
            live = 1;
        }
    }
    (void)s->bs->FreePool(handles);
    if (live && (EFI_ERROR(s->bs->HandleProtocol(h, &loadedImageGuid, &p)) ||
                 (p == NULL) ||
                 (((EFI_LOADED_IMAGE*)p)->ParentHandle != s->parent))) {
        live = 0;
    }
    return live;
}

int wolfFDO_SinkEfiImageStart(WOLFFDO_SINK_EFI_IMAGE* s, EFI_STATUS* status)
{
    EFI_STATUS st;
    EFI_HANDLE h;
    int live;

    if ((s == NULL) || (s->loaded == NULL)) {
        return WOLFFDO_E_NOT_FOUND;
    }
    if (s->unsure) {
        return WOLFFDO_E_STORAGE;
    }
    h = s->loaded;
    /* an application that ran is unloaded when it returns */
    s->loaded = NULL;
    st = s->bs->StartImage(h, NULL, NULL);
    if (status != NULL) {
        *status = st;
    }
    /* an error may also be the exit status of an application that ran,
     * which the firmware has unloaded and whose handle is gone: only a
     * handle still in the handle database, carrying our image, was
     * refused before it ran */
    if (EFI_ERROR(st)) {
        live = image_live(s, h);
        if ((live == 1) && EFI_ERROR(s->bs->UnloadImage(h))) {
            s->loaded = h;
        }
        else if (live < 0) {
            /* not known whether it ran: kept for Free to look again,
             * never started */
            s->loaded = h;
            s->unsure = 1;
        }
        if (live != 0) {
            s->lastStatus = st;
            return WOLFFDO_E_STORAGE;
        }
    }
    return WOLFFDO_SUCCESS;
}

/* a handle not known to be ours still is unloaded only once it is: one
 * that is gone may since name another image */
static void drop_image(WOLFFDO_SINK_EFI_IMAGE* s)
{
    if ((s->loaded != NULL) &&
        (!s->unsure || (image_live(s, s->loaded) == 1))) {
        (void)s->bs->UnloadImage(s->loaded);
    }
    s->loaded = NULL;
    s->unsure = 0;
}

void wolfFDO_SinkEfiImageFree(WOLFFDO_SINK_EFI_IMAGE* s)
{
    if (s == NULL) {
        return;
    }
    drop_image(s);
    release_buf(s);
}
