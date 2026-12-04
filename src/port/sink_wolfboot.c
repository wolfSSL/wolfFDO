/* sink_wolfboot.c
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
#include <wolffdo/port/sink_wolfboot.h>

/* the partition layout of the wolfBoot build, which wolfboot.h needs */
#include <target.h>
#include <wolfboot/wolfboot.h>

/* the update partition has its own size when it differs from the boot
 * partition (monolithic self-update, compressed update); older wolfBoot
 * trees size both with WOLFBOOT_PARTITION_SIZE */
#ifdef WOLFBOOT_PARTITION_UPDATE_SIZE
    #define SINK_UPDATE_SZ WOLFBOOT_PARTITION_UPDATE_SIZE
#else
    #define SINK_UPDATE_SZ WOLFBOOT_PARTITION_SIZE
#endif
#ifdef WOLFFDO_SINK_WOLFBOOT_NSC
/* the non-secure application of a TrustZone build: wolfBoot's secure side
 * owns the update partition and is reached through its secure gateway */
#define sink_unlock()           do { } while (0)
#define sink_lock()             do { } while (0)
#define sink_erase(s)           wolfBoot_nsc_erase_update(0u, (uint32_t)(s)->size)
#define sink_write(s, off, d, n) wolfBoot_nsc_write_update((uint32_t)(off), (d), (uint32_t)(n))
#define sink_trigger()          wolfBoot_nsc_update_trigger()
#define sink_version(p)         wolfBoot_nsc_get_image_version(p)
#define sink_state(p, st)       wolfBoot_nsc_get_partition_state((p), (st))
#else
#include <hal.h>
#define sink_unlock()           hal_flash_unlock()
#define sink_lock()             hal_flash_lock()
#define sink_erase(s)           hal_flash_erase((s)->base, (int)(s)->size)
#define sink_write(s, off, d, n) hal_flash_write((s)->base + (off), (d), (int)(n))
#define sink_trigger()          wolfBoot_update_trigger()
#define sink_version(p)         wolfBoot_get_image_version(p)
#define sink_state(p, st)       wolfBoot_get_partition_state((p), (st))
#endif

/* wolfBoot image header magic, little endian "WOLF" */
#define SINK_IMAGE_MAGIC 0x464C4F57u

static int flush_page(WOLFFDO_SINK_WOLFBOOT* s, size_t len)
{
    int ret = 0;

    if (len > 0u) {
        if ((s->written + len) > (s->size - s->sector)) {
            ret = -1;
        }
        else if (sink_write(s, s->written, s->page, len) != 0) {
            ret = -1;
        }
        else {
            s->written += len;
        }
    }
    s->buffered = 0u;
    return ret;
}

static int wb_begin(void* ctx, const char* name, size_t nameLen,
                    uint32_t length)
{
    WOLFFDO_SINK_WOLFBOOT* s = (WOLFFDO_SINK_WOLFBOOT*)ctx;
    uint8_t state = 0u;
    int ret = -1;

    (void)name;
    (void)nameLen;
    if (s == NULL) {
        return -1;
    }
    /* while the running image is unconfirmed the update partition holds
     * the image wolfBoot would fall back to; confirm first, then update */
    if ((sink_state(PART_BOOT, &state) == 0) && (state == IMG_STATE_TESTING)) {
        s->unconfirmed = 1;
        return -1;
    }
    /* the last sector of the partition holds the wolfBoot trailer */
    if ((length == 0u) || (length <= (s->size - s->sector))) {
        s->written = 0u;
        s->buffered = 0u;
        s->triggered = 0;
        sink_unlock();
        ret = sink_erase(s);
        if (ret != 0) {
            sink_lock();
        }
    }
    return (ret == 0) ? 0 : -1;
}

static int wb_write(void* ctx, const uint8_t* data, size_t len)
{
    WOLFFDO_SINK_WOLFBOOT* s = (WOLFFDO_SINK_WOLFBOOT*)ctx;
    uint32_t magic;
    size_t n;
    int ret = 0;

    if (s == NULL) {
        return -1;
    }
    /* refuse anything that is not a wolfBoot image before touching flash */
    if ((s->written == 0u) && (s->buffered < 4u) &&
        ((s->buffered + len) >= 4u)) {
        memcpy(s->page + s->buffered, data, 4u - s->buffered);
        magic = (uint32_t)s->page[0] | ((uint32_t)s->page[1] << 8) |
                ((uint32_t)s->page[2] << 16) | ((uint32_t)s->page[3] << 24);
        if (magic != SINK_IMAGE_MAGIC) {
            return -1;
        }
    }
    while ((ret == 0) && (len > 0u)) {
        n = sizeof(s->page) - s->buffered;
        if (n > len) {
            n = len;
        }
        memcpy(s->page + s->buffered, data, n);
        s->buffered += n;
        data += n;
        len -= n;
        if (s->buffered == sizeof(s->page)) {
            ret = flush_page(s, sizeof(s->page));
        }
    }
    return ret;
}

static int wb_end(void* ctx, int ok)
{
    WOLFFDO_SINK_WOLFBOOT* s = (WOLFFDO_SINK_WOLFBOOT*)ctx;
    int ret = -1;

    if (s != NULL) {
        ret = 0;
        if (ok && (s->buffered > 0u)) {
            memset(s->page + s->buffered, 0xFF, sizeof(s->page) - s->buffered);
            ret = flush_page(s, sizeof(s->page));
        }
        if (ok && (ret == 0) && (s->written > 0u)) {
            /* the Owner may serve the running image again; wolfBoot would
             * refuse the swap and the device would reboot for nothing */
            s->stagedVersion = sink_version(PART_UPDATE);
            if (s->stagedVersion > sink_version(PART_BOOT)) {
                sink_trigger();
                s->triggered = 1;
            }
        }
        sink_lock();
    }
    return ret;
}

const WOLFFDO_DL_SINK wolfFDO_SinkWolfBoot = { wb_begin, wb_write, wb_end };

int wolfFDO_SinkWolfBootInit(WOLFFDO_SINK_WOLFBOOT* s)
{
    int ret = WOLFFDO_E_INVALID_ARG;

    if (s != NULL) {
        memset(s, 0, sizeof(*s));
        s->base = (uintptr_t)WOLFBOOT_PARTITION_UPDATE_ADDRESS;
        s->size = (size_t)SINK_UPDATE_SZ;
        s->sector = (size_t)WOLFBOOT_SECTOR_SIZE;
        ret = WOLFFDO_SUCCESS;
    }
    return ret;
}
