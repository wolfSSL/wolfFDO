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
