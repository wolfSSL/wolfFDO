# Captured go-fdo vectors

`tests/to_vectors.h` and `tests/di_vectors.h` hold the bytes of real FDO 2.0 messages, taken from the go-fdo reference implementation so the parsers are tested against what another implementation sends. `make -C tools/vectors` rebuilds them from the transcripts in `captures/`; `make -C tools/vectors check` (run by CI) fails when the headers and the transcripts disagree.

## Source

go-fdo pull request 285 (the FDO 2.0 series), head commit `ca3a0a2ca3beead5a11d34363221e7c980b36243`, built with Go 1.25 from `examples/cmd`. The transcripts are the client side of a DI and a TO1/TO2 run with `-debug`, which prints every message body in CBOR diagnostic notation; `log2vectors.py` encodes those back to deterministic CBOR and picks the messages named in its `TABLES`.

```
fdo-cmd -debug server -http 127.0.0.1:9998 -db di.db -download <file> &
fdo-cmd -debug client -fdo-version 200 -di http://127.0.0.1:9998 \
    -di-key ec256 -kex ECDH256 -cipher A128GCM -blob cred.bin 2> captures/client200_di.log
fdo-cmd -debug client -fdo-version 200 -kex ECDH256 -cipher A128GCM \
    -download <dir> -blob cred.bin 2> captures/client200_to.log
```

`tests/delegate_vectors.h` is not generated: its keys and certificates came from the same server's `delegate create`, `delegate print <name> SECP256R1`, `delegate key <name>` and `-print-owner-private SECP256R1` outputs, converted from PEM to DER.
