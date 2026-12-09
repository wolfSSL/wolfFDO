# wolfFDO change log

## Unreleased

* fdo.bmo (`WOLFFDO_HAVE_BMO`, `make BMO=1`): bare metal onboarding images streamed into a download sink with SHA-256 or SHA-384 checked, BIOS parameter sets, channel authority for the Owner and provisioning (PERM.7) delegates, COSE_Sign1 artifacts signed by the Owner or a delegate x5chain, and scope checks; `examples/onboard` enables it with `WOLFFDO_BMO=1`, `tools/interop/run_bmo.sh` runs it against go-fdo pull request 208 in CI, and `fuzz_bmo` fuzzes the signed artifacts past their signature check.
* Delegate chains grant the provisioning permission (PERM.7).
* COSE_Sign1 protected headers may carry text labels.
* `WOLFFDO_KEX20_DEVICE_RAND_FIRST` puts the device's random first in the FDO 2.0 ShSe.

## 0.1.0 (2026-12-04)

The first version: the FDO 2.0 and 1.1 device agent with its software, TPM 2.0 and wolfBoot backends, the host examples, the NUCLEO-H563ZI agent, and the test suite with the mock Owner, the fuzz harnesses and the go-fdo interoperability matrix.

Library changes since the first hardware runs:

* A delegate needs the new-credential permission for a resale and the disable permission for DispDisable; a redirect-only delegate may not onboard.
* An inactive credential (after DispDisable) refuses TO1 and TO2 with `WOLFFDO_E_INACTIVE`.
* maxOwnerMessageSize is honored, an Owner message larger than the maxOwnerServiceInfoSz the device gave is `WOLFFDO_E_LIMIT` (ErrorMessage code 100), a protocol version other than the one asked for is refused at DI, and the voucher's HMAC type must be the credential's.
* RendezvousInfo: a malformed or unusable directive is skipped, the IP address of a directive is tried after its DNS name, RVDelaysec is honored, and the next attempt waits the specification's pause after the last directive fails.
* The ECDH peer key is validated, RSA Owner keys below 2048 bits and protected headers with `crit` are refused, trailing bytes after a COSE_Sign1 are an error.
* Any non-2xx HTTP status without an ErrorMessage is `WOLFFDO_E_HTTP`; IPv6 hosts are bracketed.
* Signatures are made and checked from a streamed Sig_structure digest, so no message has to fit a scratch buffer; the TO2 context lost its second verify key, the devmod copy and the key exchange parameter copy.
* The credential store works in the message buffer unless a scratch is configured, and the slot probe reads headers only.
* `wolfFDO_Init` checks the context size and a build-option id against the library's.
* fdo.upload: the Owner asks for a file by name and the device sends it a chunk per round from a `WOLFFDO_UL_SOURCE`, with its SHA-384 when asked; checked against go-fdo in the interop run.
* fdo.wget: the device fetches the URL the Owner gives on a transport of its own, a slice per round, into a download sink (Content-Length, chunked or close-delimited bodies, an optional URL check), and answers done or error; checked against go-fdo in the interop run, and its HTTP response parsing has a fuzz harness (`fuzz_wget`).
* Examples: `examples/onboard` runs only allow-listed programs for fdo.command, and `tools/interop/wolfboot_sim.sh` checks a firmware update through FDO on the wolfBoot simulator end to end.
* `WOLFFDO_NO_DOWNLOAD`, `WOLFFDO_NO_UPLOAD`, `WOLFFDO_NO_WGET`, `WOLFFDO_NO_COMMAND`, `WOLFFDO_NO_MLKEM`, `WOLFFDO_NO_MLDSA` and `WOLFFDO_NO_SHA384` leave their code and buffers out.
* `wolfFDO_ErrorString`, a `WOLFFDO_DEBUG` log callback, module and backend error codes reported as they are, voucher failures as `WOLFFDO_E_VOUCHER` (ErrorMessage code 2), delegate refusals as `WOLFFDO_E_DELEGATE` (code 104).
* A zero sgType or hmacType takes the profile's default; an FDO 1.1 credential with a post-quantum suite preferred falls back to ECDH256.
* The TLS transport's CA mode matches an IP host against the certificate's IP entries.
* The TLS transport runs over any transport (`wolfFDO_NetTlsInit(n, tcp, tcpCtx)`, `net_posix` or `net_wolfip`) through wolfSSL I/O callbacks.
* A kept-alive connection the server closed without `Connection: close` is detected on the next message, which goes again once on a fresh connection.
* `afterTo1` in the configuration runs between TO1 and TO2 inside `wolfFDO_Onboard`, so a device that confirms its image there keeps the retry policy, and any error the hook returns ends the onboarding; modules are told when TO2 ends.
* The credential blob format is version 2 (it carries the HMAC type); a device with a version 1 blob runs DI again.
* The key exchange order constants are `WOLFFDO_KEX_PEER_RAND_FIRST` and `WOLFFDO_KEX_OWN_RAND_FIRST`; the example environment variables are `FDO_*`.

Build and tooling:

* `sources.mk` feeds the Makefile, the size tool, the H563 build, the fuzz harnesses and `CMakeLists.txt`; objects live under `build/<config>/`; `make install` with `wolffdo.pc`; `WERROR=1` and the stricter warning set; `config/user_settings_cortexm.h` shared by the footprint build and the H563 example.
* Tests: a name filter and `FDO_TEST_SEED`, port tests, the mock Owner with ML-KEM, P-384 and RSA-3072 Owners, bent replies and resale adoption, a TO2 fuzz harness, `make coverage`, `tools/vectors`, `tools/interop`.
* CI: every build switch, coverage, a software TPM, the H563 image, go-fdo interop and the footprint budget.
* `make check-wolfip`: the wolfIP transport against the mock Owner over two in-process wolfIP stacks with the H563's socket and buffer limits, plain and with TLS against a wolfSSL server on the other stack, in CI against the pinned wolfIP tree.
* NUCLEO-H563ZI: `TLS=1` builds the agent with wolfSSL's TLS 1.3 client over wolfIP (a pinned server certificate, DI over TLS with `WOLFFDO_SERVER_TLS`) and a CI build of it; the agent runs at wolfBoot's 248 MHz PLL1 once Ethernet is up, and takes its MAC from the chip's unique ID (or `WOLFFDO_ETH_MAC`) instead of wolfIP's fixed default.
