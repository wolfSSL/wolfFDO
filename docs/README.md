# wolfFDO API reference

wolfFDO is a device-side implementation of the FIDO Device Onboard (FDO) 2.0 protocol for embedded targets, with FDO 1.1 alongside. The project README covers building, configuration, porting, the examples and testing; this reference documents the stable API in `wolffdo/wolffdo.h` and the port headers in `wolffdo/port/`.

* [Device agent](group__wolfFDO__Agent.html): `WOLFFDO_CTX`, `wolfFDO_Init`, `wolfFDO_DI`, `wolfFDO_Onboard` and the rest of the flow
* [Configuration and callbacks](group__wolfFDO__Config.html): `WOLFFDO_CONFIG` and the transport, credential store, key, sink, source and runner callbacks a port supplies
* [Errors and logging](group__wolfFDO__Errors.html): the return convention, the `WOLFFDO_E_*` codes and the ErrorMessage each maps to
* [Protocol parameter values](group__wolfFDO__Params.html): signature types, key exchange suites, ciphers, dispositions
* [Device credential](group__wolfFDO__Credential.html): the DeviceCredential, its serialized form and the two-slot store
* [ServiceInfo modules](group__wolfFDO__Modules.html): fdo.download, fdo.upload, fdo.wget, fdo.command, fdo.bmo and custom modules
* [Port backends](group__wolfFDO__Port.html): POSIX and wolfIP transports, TLS, file, flash and TPM 2.0 credential stores, software and TPM 2.0 keys, the wolfBoot sink, the fdo.command runners
* [Protocol building blocks](group__wolfFDO__LowLevel.html): the HTTP client, RendezvousInfo interpretation and the DI, TO1 and TO2 runs, for a custom agent

Every function returns `WOLFFDO_SUCCESS` (0) or a negative `WOLFFDO_E_*` code unless its documentation says otherwise. A `WOLFFDO_CTX` and everything registered with it belong to one thread at a time. `wolffdo/types.h` and `wolffdo/crypto.h` hold the wire types and crypto helpers the library and its tests use; apart from the few types documented here, they may change between releases until 1.0.

Build this reference with `make doc` (Doxygen 1.9 or later); the HTML lands in `docs/html/`.
