# wolfFDO on the NUCLEO-H563ZI

The FDO device agent as the non-secure application of a TrustZone wolfBoot on the NUCLEO-H563ZI (STM32H563ZI, Cortex-M33). It brings the on-board Ethernet up with wolfIP (DHCP, with a static fallback), runs DI on the first boot and an onboarding on every later one, keeps the device key and the credential in flash, and stages a firmware image delivered through fdo.download, or through fdo.bmo with `BMO=1`, in wolfBoot's update partition through the secure gateway. An image confirms itself once it has completed TO1, before TO2 can stage the next one.

## What it needs

- `arm-none-eabi-gcc`, STM32CubeProgrammer (`STM32_Programmer_CLI`) and a host on the same LAN running the go-fdo server (see `tools/interop/README.md` for building it).
- A wolfIP tree and a wolfBoot tree. CI uses the commits pinned in `.github/workflows/build.yml` (job `stm32h563`).
- The board with TrustZone enabled (`TZEN=1`) as wolfBoot's STM32H5 documentation describes (`docs/Targets.md` in wolfBoot).

## wolfBoot

The agent keeps its credential and key in flash outside wolfBoot's partitions, which the non-secure side can only reach through an SAU window that wolfBoot does not open today. `wolfboot_ns_data.patch` adds it: `WOLFBOOT_NS_DATA_ADDRESS` and `WOLFBOOT_NS_DATA_SIZE` open SAU region 5 over that area in `hal/stm32_tz.c`. The same change is proposed upstream as [wolfBoot pull request 1023](https://github.com/wolfSSL/wolfBoot/pull/1023); once it is merged the patch is no longer needed.

```
cd <wolfBoot tree>
git submodule update --init lib/wolfssl
git apply <wolfFDO>/examples/stm32h563/wolfboot_ns_data.patch
cp config/examples/stm32h5.config .config
echo 'CFLAGS_EXTRA+=-DWOLFBOOT_NS_DATA_ADDRESS=0x081A2000 -DWOLFBOOT_NS_DATA_SIZE=0x6000' >> .config
make keytools && make
```

Flash wolfBoot as its STM32H5 documentation describes. The data area must also be non-secure in the option bytes: bank 2 is secure up to `SECWM2_END`, which must end at the sector before 0x081A2000, that is 0x50 (sectors 0x00-0x50 secure, 0x51 up non-secure). With wolfBoot pull request 1023, `tools/scripts/set-stm32-tz-option-bytes.sh` sets this from the `.config`.

## Flash layout

| Address | Size | Use |
|---|---|---|
| 0x08060000 | | the signed agent image (wolfBoot boot partition) |
| 0x081A2000 | 8 KB | credential slot A |
| 0x081A4000 | 8 KB | credential slot B |
| 0x081A6000 | 8 KB | device key (P-256 private key DER behind a magic, length and CRC-32 header) |

Erasing the three sectors at 0x081A2000 makes the next boot run DI again with a new key.

## Building and flashing

```
make -C examples/stm32h563 WOLFIP=<wolfIP tree> WOLFBOOT=<wolfBoot tree> \
    EXTRA_CFLAGS='-DWOLFFDO_SERVER_HOST=\"<server ip>\"'
make -C examples/stm32h563 WOLFIP=<wolfIP tree> WOLFBOOT=<wolfBoot tree> \
    STLINK_SN=<probe serial> flash
```

`flash` writes the signed image to 0x08060000 with `STM32_Programmer_CLI`; `STLINK_SN` selects the probe when several are attached. `VERSION=2` builds the image to serve through fdo.download for an update test, and `VERSION=3 EXTRA_CFLAGS=-DWOLFFDO_NO_CONFIRM` one that never confirms itself, to see wolfBoot roll back.

| Option | Default | Effect |
|---|---|---|
| `WOLFFDO_SERVER_HOST`, `WOLFFDO_SERVER_PORT` | 192.168.1.100, 9995 | the manufacturer server for DI |
| `WOLFFDO_DEVICE_INFO` | `wolffdo-h563` | DeviceInfo sent at DI |
| `WOLFIP_IP`, `WOLFIP_NETMASK`, `WOLFIP_GW`, `WOLFIP_STATIC_DNS_IP` | 192.168.1.230/24, gateway .1 | the address used when no DHCP lease arrives |
| `WOLFFDO_ETH_MAC` | hashed from the chip's unique ID | a fixed MAC, as `0x02,...` |
| `BMO=1` | off | also take a firmware image through fdo.bmo, built in `build_bmo/` |
| `TLS=1` with `WOLFFDO_TLS_PIN` | off | TLS 1.3 to the servers, pinned to the SHA-256 of the server certificate when RendezvousInfo carries no hash; `-DWOLFFDO_SERVER_TLS` runs DI over TLS too |

## Running

Start the server on the host the board can reach, with its own address as the external address so the rendezvous information it issues points back at it:

```
fdo server -http 0.0.0.0:9995 -ext-http <server ip>:9995 -reuse-cred \
    -db h563.db -download <signed image, e.g. VERSION=2>
```

The console is the ST-LINK virtual COM port at 115200 baud. The first boot prints the DI result and the credential; a reset then onboards, stages the downloaded image and reboots into wolfBoot, which installs it; the new image confirms itself at its own onboarding, which the server accepts with credential reuse.

## Firmware over fdo.bmo

With `BMO=1` the agent also registers fdo.bmo next to fdo.download. It accepts only an image of type `application/vnd.fdo.firmware-image`, offered on the TO2 channel or as an Owner-signed artifact, and stages it through the same wolfBoot sink, which refuses data without a wolfBoot header and requests the update only for a newer version; wolfBoot checks the signature before installing it. The board reboots into wolfBoot once TO2 has completed, so the credential is settled before the new image runs. The agent runs DI at FDO 2.0, and the go-fdo branch that implements fdo.bmo (pinned in the `interop-bmo` CI job) puts the Device random first in the FDO 2.0 shared secret, so build the agent with `-DWOLFFDO_KEX20_DEVICE_RAND_FIRST` for it (`make ... BMO=1 clean` first when `build_bmo/` already holds a build without it):

```
fdo server -http 0.0.0.0:9995 -ext-http <server ip>:9995 -reuse-cred -db h563.db \
    -bmo application/vnd.fdo.firmware-image:<signed image, e.g. VERSION=2>
```

Add `-bmo-sign` to send the offer as an Owner-signed artifact.
