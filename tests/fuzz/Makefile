# libFuzzer harnesses for wolfFDO
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Builds the library and wolfCOSE with clang fuzzer and AddressSanitizer
# instrumentation into build/ and links one binary per harness. wolfSSL is
# the uninstrumented static library of the top-level build from the
# submodule (`make` in the top directory first), or an install named with
# WOLFSSL_PREFIX.
#
#   make -C tests/fuzz run SECONDS=60
#   make -C tests/fuzz WOLFSSL_PREFIX=... run
#
# The corpus directory seeds from the captured go-fdo vectors and grows
# with every run (CI keeps it in its cache); fdo.dict holds the CBOR
# heads, keys and HTTP tokens the mutator should try.

include $(dir $(lastword $(MAKEFILE_LIST)))../../sources.mk

CC          = clang
TOP         = ../..
WOLFCOSE    = $(TOP)/lib/wolfCOSE
OUT         = build
SECONDS    ?= 60

# -I with a system-header prefix, not -isystem: Apple clang searches
# /usr/local/include ahead of -isystem directories
ifdef WOLFSSL_PREFIX
WOLFSSL_CFLAGS = -I$(WOLFSSL_PREFIX)/include --system-header-prefix=wolfssl/
WOLFSSL_LIBS   = -L$(WOLFSSL_PREFIX)/lib -lwolfssl
RUN_ENV        = LD_LIBRARY_PATH=$(WOLFSSL_PREFIX)/lib
else
WOLFSSL_CFLAGS = -DWOLFSSL_USER_SETTINGS -I$(TOP)/config -I$(TOP)/lib/wolfssl \
                 --system-header-prefix=wolfssl/
WOLFSSL_LIBS   = $(TOP)/build/host/libwolfssl.a -lm
WOLFSSL_DEP    = $(TOP)/build/host/libwolfssl.a
RUN_ENV        =
endif

FUZZ_CFLAGS = -fsanitize=fuzzer-no-link,address,undefined \
              -fno-sanitize-recover=all -fno-omit-frame-pointer -g -O1
# wolfCrypt's ML-DSA arithmetic wraps on purpose and its AES-GCM reads
# words unaligned; wolfCOSE is compiled with the harness flags
TP_FUZZ_CFLAGS = $(FUZZ_CFLAGS) -fno-sanitize=signed-integer-overflow,alignment
CFLAGS  = $(FUZZ_CFLAGS) -std=c99 -Wall -Wextra
CFLAGS += -DHAVE_ANONYMOUS_INLINE_AGGREGATES=1 -D_POSIX_C_SOURCE=200112L
CFLAGS += -DWOLFFDO_HAVE_BMO
CFLAGS += -I$(TOP)/include -I$(TOP)/tests -I$(WOLFCOSE)/include $(WOLFSSL_CFLAGS)
CFLAGS += -DWOLFCOSE_ENABLE_DEPRECATED_ALGS -DWOLFCOSE_ENABLE_ES384 \
          -DWOLFCOSE_ENABLE_EXT_SIGN -DWOLFCOSE_ENABLE_HMAC384 \
          -DWOLFCOSE_ENABLE_AESCCM -DWOLFCOSE_ENABLE_MLDSA
LDFLAGS = -fsanitize=fuzzer,address,undefined
LDLIBS  = $(WOLFSSL_LIBS)

FDO_SRC  = $(addprefix $(TOP)/src/,$(WOLFFDO_CORE_SRC))
COSE_SRC = $(wildcard $(WOLFCOSE)/src/*.c)
FDO_OBJ  = $(patsubst $(TOP)/src/%.c,$(OUT)/fdo/%.o,$(FDO_SRC))
COSE_OBJ = $(patsubst $(WOLFCOSE)/src/%.c,$(OUT)/cose/%.o,$(COSE_SRC))
HARNESSES = $(OUT)/fuzz_bmo $(OUT)/fuzz_decode $(OUT)/fuzz_http $(OUT)/fuzz_svcinfo \
            $(OUT)/fuzz_to2 $(OUT)/fuzz_wget

all: $(HARNESSES)

$(OUT)/fdo/%.o: $(TOP)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/cose/%.o: $(WOLFCOSE)/src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(TP_FUZZ_CFLAGS) $(filter-out $(FUZZ_CFLAGS),$(CFLAGS)) -w -c $< -o $@

$(OUT)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

# the TO2 harness drives the device through the mock Owner of the tests,
# with the software key backend on both sides
$(OUT)/mock_owner.o: $(TOP)/tests/mock_owner.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/port/%.o: $(TOP)/src/port/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/fuzz_to2: $(OUT)/mock_owner.o $(OUT)/port/key_sw.o

$(OUT)/fuzz_%: $(OUT)/fuzz_%.o $(FDO_OBJ) $(COSE_OBJ) $(WOLFSSL_DEP)
	$(CC) $(LDFLAGS) $(filter %.o,$^) $(LDLIBS) -o $@

$(TOP)/build/host/libwolfssl.a:
	$(MAKE) -C $(TOP) build/host/libwolfssl.a

corpus: gen_corpus.py
	python3 -I gen_corpus.py $(TOP)/tests corpus

# every harness runs for SECONDS; a finding ends the run with its status
run: $(HARNESSES) corpus
	@fail=0; for h in bmo decode http svcinfo to2 wget; do \
	  echo "=== fuzz_$$h ($(SECONDS)s)"; \
	  $(RUN_ENV) ASAN_OPTIONS=detect_leaks=1 UBSAN_OPTIONS=print_stacktrace=1 \
	    timeout $$(( $(SECONDS) + 60 )) $(OUT)/fuzz_$$h corpus/$$h -dict=fdo.dict \
	    -max_total_time=$(SECONDS) -max_len=4096 -timeout=10 \
	    -print_final_stats=1 > $(OUT)/fuzz_$$h.log 2>&1; rc=$$?; \
	  grep -E "^#[0-9]+\s+DONE|stat::|SUMMARY|ERROR|crash-|timeout-|oom-" $(OUT)/fuzz_$$h.log; \
	  echo "exit $$rc"; if [ $$rc -ne 0 ]; then fail=1; fi; \
	done; exit $$fail

clean:
	rm -rf $(OUT) corpus

.PHONY: all corpus run clean
