/* hello.c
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

/* The test image the interop script delivers through fdo.bmo: prints one
 * line and returns to the agent that started it. */

#include <efi.h>
#include <efilib.h>

/* the harness builds one that fails, for an image that runs and errors */
#ifndef HELLO_STATUS
#define HELLO_STATUS EFI_SUCCESS
#endif

EFI_STATUS efi_main(EFI_HANDLE image, EFI_SYSTEM_TABLE* st)
{
    InitializeLib(image, st);
    Print(L"hello from the image fdo.bmo delivered\n");
    return HELLO_STATUS;
}
