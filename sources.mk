# wolfFDO source lists, one file per line so that the Makefiles and
# CMakeLists.txt read the same list.
#
# Copyright (C) 2026 wolfSSL Inc.

# the device agent, relative to src/
WOLFFDO_CORE_SRC += fdo_cbor.c
WOLFFDO_CORE_SRC += fdo_types.c
WOLFFDO_CORE_SRC += fdo_crypto.c
WOLFFDO_CORE_SRC += fdo_http.c
WOLFFDO_CORE_SRC += fdo_msg.c
WOLFFDO_CORE_SRC += fdo_cose.c
WOLFFDO_CORE_SRC += fdo_cred.c
WOLFFDO_CORE_SRC += fdo_eat.c
WOLFFDO_CORE_SRC += fdo_kex.c
WOLFFDO_CORE_SRC += fdo_di.c
WOLFFDO_CORE_SRC += fdo_to1.c
WOLFFDO_CORE_SRC += fdo_to2.c
WOLFFDO_CORE_SRC += fdo_to2_ovhdr.c
WOLFFDO_CORE_SRC += fdo_to2_svcinfo.c
WOLFFDO_CORE_SRC += fdo_to2_setup.c
WOLFFDO_CORE_SRC += fdo_to2_v11.c
WOLFFDO_CORE_SRC += fdo_sim_download.c
WOLFFDO_CORE_SRC += fdo_sim_upload.c
WOLFFDO_CORE_SRC += fdo_sim_wget.c
WOLFFDO_CORE_SRC += fdo_sim_command.c
WOLFFDO_CORE_SRC += fdo_sim_bmo.c
WOLFFDO_CORE_SRC += fdo_delegate.c
WOLFFDO_CORE_SRC += fdo_rv.c
WOLFFDO_CORE_SRC += fdo.c

# the POSIX backends, relative to src/port/
WOLFFDO_PORT_POSIX_SRC += net_posix.c
WOLFFDO_PORT_POSIX_SRC += net_tls.c
WOLFFDO_PORT_POSIX_SRC += cred_file.c
WOLFFDO_PORT_POSIX_SRC += key_sw.c
WOLFFDO_PORT_POSIX_SRC += cred_flash.c
WOLFFDO_PORT_POSIX_SRC += cmd_posix.c
WOLFFDO_PORT_POSIX_SRC += cmd_allow.c

# the TPM 2.0 backends (wolfTPM), relative to src/port/
WOLFFDO_PORT_TPM_SRC += key_tpm.c
WOLFFDO_PORT_TPM_SRC += cred_tpm.c

# the bare-metal backends an embedded target picks from, relative to src/port/
WOLFFDO_PORT_EMBEDDED_SRC += key_sw.c
WOLFFDO_PORT_EMBEDDED_SRC += cred_flash.c
WOLFFDO_PORT_EMBEDDED_SRC += net_wolfip.c
WOLFFDO_PORT_EMBEDDED_SRC += sink_wolfboot.c

# the wolfCrypt sources the host profile (config/user_settings.h) needs,
# relative to the wolfSSL tree
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/aes.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/asn.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/coding.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/cryptocb.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/dh.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/ecc.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/error.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/hash.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/hmac.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/kdf.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/logging.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/memory.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/random.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/rsa.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/sha.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/sha256.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/sha512.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/sha3.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/signature.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/sp_int.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wc_encrypt.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wc_mldsa.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wc_mlkem.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wc_mlkem_poly.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wc_port.c
WOLFFDO_WOLFSSL_SRC += wolfcrypt/src/wolfmath.c
WOLFFDO_WOLFSSL_SRC += src/ssl.c
WOLFFDO_WOLFSSL_SRC += src/internal.c
WOLFFDO_WOLFSSL_SRC += src/keys.c
WOLFFDO_WOLFSSL_SRC += src/tls.c
WOLFFDO_WOLFSSL_SRC += src/tls13.c
WOLFFDO_WOLFSSL_SRC += src/wolfio.c

# the wolfTPM sources the TPM example needs, relative to the wolfTPM tree
WOLFFDO_WOLFTPM_SRC += src/tpm2.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_packet.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_param_enc.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_tis.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_wrap.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_cryptocb.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_asn.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_util.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_linux.c
WOLFFDO_WOLFTPM_SRC += src/tpm2_crypto.c
WOLFFDO_WOLFTPM_SRC += hal/tpm_io.c
