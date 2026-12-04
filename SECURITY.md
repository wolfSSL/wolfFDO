# Security Policy

wolfFDO follows the wolfSSL Inc. security policy:
https://github.com/wolfSSL/wolfssl/blob/master/SECURITY-POLICY.md

## Reporting a Vulnerability

Please do not open a public issue for a security problem. Send it to **support@wolfssl.com** using the wolfSSL Vulnerability Report Template:
https://github.com/wolfSSL/wolfssl/blob/master/SECURITY-REPORT-TEMPLATE.md

Include the wolfFDO version or commit, the build options (`include/wolffdo/settings.h` defines and the port in use), and a reproducer: the message an Owner, Rendezvous Server or Manufacturer sends, or a fuzz input for one of the harnesses in `tests/fuzz/`.

## Scope

The library under `src/` and `include/` is in scope. The programs in `examples/`, the tests, the mock Owner and the tools are not; the README's Security notes say which example behaviour an integrator must replace (for instance the fdo.command allow-list and the fdo.wget URL check).
