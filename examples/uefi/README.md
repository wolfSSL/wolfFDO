# wolfFDO as a UEFI application

The FDO device agent as an x86_64 UEFI application, built with gnu-efi and run before ExitBootServices. It reaches the servers over the firmware's EFI_TCP4 protocol, runs DI on the first boot and an onboarding on every boot, keeps the device key and the credential in non-volatile UEFI variables, and starts a UEFI image the Owner delivers through fdo.bmo once onboarding has finished. It runs under QEMU with OVMF and needs no hardware.

This is a prototype for development. The device key and the credential are plain UEFI variables (non-volatile, boot services only, so not readable from the OS through the runtime services), which any other UEFI application, or anyone with the flash image, can read or replace. A production device keeps them in a TPM 2.0; the TPM backends in `src/port/key_tpm.c` and `cred_tpm.c` need a wolfTPM transport over EFI_TCG2_PROTOCOL, which does not exist yet.

## What it needs

- gcc and binutils for x86_64, gnu-efi (`crt0-efi-x86_64.o`, `elf_x86_64_efi.lds`, `libefi.a`, `libgnuefi.a` in `/usr/lib`, headers in `/usr/include/efi`; `GNUEFI_LIB` and `GNUEFI_INC` point elsewhere), tested with gnu-efi 3.0.15.
- To run it: `qemu-system-x86_64` and OVMF (`OVMF_CODE_4M.fd` and `OVMF_VARS_4M.fd` in `/usr/share/OVMF`; `OVMF_CODE` and `OVMF_VARS` point elsewhere), tested with OVMF 2024.02.
- A go-fdo server with the owner side of fdo.bmo for the image delivery (`tools/interop/README.md`); any go-fdo server for DI and onboarding alone.

On Ubuntu: `apt install gnu-efi ovmf qemu-system-x86`.

## Building

```
make -C examples/uefi
make -C examples/uefi EXTRA_CFLAGS='-DWOLFFDO_SERVER_HOST=\"<ip>\"'
```

The build writes `build/wolffdo.efi` and `build/hello.efi`, the test image the interop script delivers. `WOLFFDO_SERVER_HOST` is the manufacturer for DI (10.0.2.2, the host under QEMU user networking, by default) and `WOLFFDO_SERVER_PORT` its port (9997); the host is a dotted-quad IPv4 address, since the transport has no DNS. `WOLFFDO_DEVICE_INFO` and `WOLFFDO_DEVICE_SERIAL` are the DeviceInfo and serial sent at DI. `WOLFFDO_EFI_PROTVER` is the FDO version DI asks for: 101 by default, since the fdo.bmo owner tested below uses the FDO 2.0 key exchange order of an older draft; 200 for an Owner that uses the current one. `WOLFFDO_EFI_IMAGE_MAX` is the largest image accepted (64 MiB). `POWEROFF=1` powers the machine off at the end instead of returning to the boot manager. A change of any of these rebuilds the objects of that output directory.

The configuration is `config/user_settings_cortexm.h` with the DI certificate request: ES256, ECDH256 and A128GCM, no heap.

## Running

```
make -C examples/uefi run
```

builds with the same options as a plain `make` and boots `wolffdo.efi` as `EFI/BOOT/BOOTX64.EFI` from a directory ESP, so options such as `EXTRA_CFLAGS` go on the `run` command line too, with a virtio NIC on QEMU user networking and a virtio RNG for EFI_RNG_PROTOCOL. The variable store is a copy of `OVMF_VARS_4M.fd` in `build/vars.fd`, readable by its owner only since it holds the device key, so the key and credential survive from one run to the next, `make clean` included; `make reset` deletes it, so the next run is a new device. `tools/interop/run_uefi.sh` runs the whole test against go-fdo.

## How it works

- `src/port/net_efi_tcp4.c`: a `WOLFFDO_NET_CB` over EFI_TCP4. One TCP4 child per connection on the first handle with the TCP4 service binding; when there is none it connects every controller once, which is what binds the network stack to the NIC. The station address is the interface's default (DHCP); Configure is retried on EFI_NO_MAPPING for up to `configMs` while DHCP runs. Each request is polled with `Poll` until its completion event (EVT_NOTIFY_SIGNAL) fires or a timer expires; a request that times out is cancelled, then the instance is reset with `Configure(NULL)` if the cancel does not complete it (Close cannot be cancelled), waiting each time, and the data goes through buffers in the transport's own state, so the firmware never writes to memory that has been handed back. No TLS: `net_tls.c` on top would add it.
- `src/port/cred_efivar.c`: the two credential slots as the variables `WolfFdoCredA` and `WolfFdoCredB` under a wolfFDO vendor GUID. The device key is the variable `WolfFdoDevKey` (P-256 private key DER), written before DI; a credential found without its key stops the agent rather than pairing it with a new key.
- `src/port/sink_efi_image.c`: a `WOLFFDO_DL_SINK` for fdo.bmo. The agent accepts only `application/efi` with an announced size up to `WOLFFDO_EFI_IMAGE_MAX` and no `boot_args` (refused with code 1, 3 or 2 before any data), the sink allocates the pages for it once, and after wolfFDO has checked the length and hash calls `LoadImage` from the buffer, which also applies Secure Boot's db and dbx. `StartImage` runs only after `wolfFDO_Onboard` has returned and `wolfFDO_BmoResult` reports the image ready, so the new credential is stored before anything else runs.
- Entropy is EFI_RNG_PROTOCOL with the firmware's default algorithm, else RDRAND; with neither the DRBG does not start and the agent stops.
- `efi_libc.c` supplies the few C library functions wolfCrypt, wolfCOSE and wolfFDO call; gnu-efi's libefi has `memcpy` and `memset`. The build undefines `__linux__` so wolfCrypt leaves out its POSIX helpers, and links with `--no-undefined` so a missing function fails the link.

## Limitations

- x86_64 and gnu-efi only; no EDK2 package.
- IPv4 by address only: no DNS, no IPv6, no TLS. An Owner entry that gives both a hostname and an address is used by its hostname, so it fails here. Only the first network interface with TCP4 is used.
- Keys and credential in UEFI variables (see above); no TPM.
- Images must fit in memory and have an announced size, and `boot_args` are refused rather than passed as LoadOptions; Secure Boot is applied by `LoadImage` but untested; an image chained through shim needs shim's loader, and an ISO is not a PE image and is refused. The image is loaded from memory, so it has no source volume to read companion files from.
