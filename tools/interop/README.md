# Interoperability with go-fdo

`run.sh` onboards the example device against the go-fdo reference server (the FDO 2.0 series in pull request 285) and is what the `interop` job in `.github/workflows/build.yml` runs. It covers DI and two onboardings with credential reuse in FDO 2.0, DI and one onboarding in FDO 1.1, an RSA Owner with DHKEXid15, the ES384 profile, and the ML-KEM-768 and ECDH256MLKEM768 key exchanges, and checks the file delivered through fdo.download, the one the device sends back through fdo.upload, the one it fetches through fdo.wget from a local `python3 -m http.server`, and the output of `date` run through fdo.command.

## The server

go-fdo at commit `ca3a0a2ca3beead5a11d34363221e7c980b36243` with `go-fdo-pr285.patch` applied. The patch adds the Owner side of the ML-KEM suites, the resale commands (`-resale-guid`, `-import-voucher`, `-print-owner-public`) and the `-command` / `-command-may-fail` switches of the example server; none of it is needed for FDO 2.0 with the classical suites, which the unpatched tree already serves.

```
git clone https://github.com/fido-device-onboard/go-fdo && cd go-fdo   # beside wolfFDO
git fetch origin ca3a0a2ca3beead5a11d34363221e7c980b36243   # a pull request commit no branch holds
git checkout ca3a0a2ca3beead5a11d34363221e7c980b36243
git apply ../wolfFDO/tools/interop/go-fdo-pr285.patch
cd examples && go build -o ../../fdo ./cmd      # Go 1.26 or later; fdo lands beside wolfFDO
```

## Running

```
make examples                                  # in wolfFDO
tools/interop/run.sh ../fdo 9998 /tmp/interop
```

The server and example logs land in the work directory.

`wolfboot_sim.sh` adds a firmware update on the wolfBoot simulator: go-fdo sends a signed version 2 of the simulator's test application through fdo.download, `examples/onboard_wolfboot` stages it in the update partition, and the simulator must then boot version 2. CI runs it in the same job.

```
git clone https://github.com/wolfSSL/wolfBoot wbsim && cd wbsim   # in wolfFDO
git submodule update --init lib/wolfssl
cp config/examples/sim.config .config && make && cd ..
make wolfboot WOLFBOOT_DIR=wbsim
tools/interop/wolfboot_sim.sh ../fdo wbsim
``` `examples/onboard` prints the key exchange suite it negotiated, which the script checks for the post-quantum runs.

## fdo.bmo

`run_bmo.sh` runs `examples/onboard` built with `BMO=1` against the owner side of fdo.bmo, which is not in the go-fdo commit above: it is on the `fdo20-merge3` branch of github.com/bkgoodman/go-fdo (pull request 208 upstream), tested at commit `402b60a`. It covers an image on the TO2 channel, a refused offer followed by an accepted one, an Owner-signed image with a signed BIOS parameter set, an image signed by a provisioning (PERM.7) delegate, and a `not_after` scope refused with 17 because the example has no trusted clock. The device runs FDO 1.1 by default: that branch puts the Device random before the Owner random in the FDO 2.0 shared secret, as the FDO 2.0 draft specifies, and the commit above does not. Examples built with `WOLFFDO_KEX20_DEVICE_RAND_FIRST` use that order and run the same cases in FDO 2.0 with `FDO_PROTVER=200`.

```
git clone -b fdo20-merge3 https://github.com/bkgoodman/go-fdo bk-go-fdo
cd bk-go-fdo/examples && go build -o ../../fdo-bmo ./cmd && cd ../..
make BMO=1 examples                            # in wolfFDO
tools/interop/run_bmo.sh ../fdo-bmo 9996 /tmp/interop-bmo
make BMO=1 EXTRA_CFLAGS=-DWOLFFDO_KEX20_DEVICE_RAND_FIRST examples
FDO_PROTVER=200 tools/interop/run_bmo.sh ../fdo-bmo 9996 /tmp/interop-bmo20
```

## UEFI

`run_uefi.sh` builds `examples/uefi` and boots it in QEMU with OVMF against the same fdo.bmo server, with the server on the host loopback and the agent reaching it as 10.0.2.2 through QEMU user networking. It covers DI and onboarding with `hello.efi` delivered through fdo.bmo and started after onboarding, a second boot that loads the key and credential from the UEFI variable store and reuses the credential, an ISO offer refused before an image accepted, an Owner-signed image, an image above a 4 KiB size cap refused with code 3, and a server that accepts the connection and never answers. Needs gnu-efi, OVMF and QEMU (`examples/uefi/README.md`).

```
tools/interop/run_uefi.sh ../fdo-bmo 9997 /tmp/interop-uefi
```
