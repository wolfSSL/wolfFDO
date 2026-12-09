# Makefile for wolfFDO
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Targets:
#   all       - libwolffdo.a and libwolffdo_port_posix.a (with the wolfSSL
#               and wolfCOSE libraries from the submodules in lib/)
#   check     - Build and run the unit tests
#   examples  - Build the di, to1 and onboard examples
#   tpm       - Build the TPM 2.0 example from the wolfTPM submodule
#   check-tpm - Run the TPM backend against the mock Owner (needs a TPM, or
#               TPM=swtpm CONFIG=swtpm and a simulator on localhost:2321)
#   wolfboot  - Build the wolfBoot simulator example (WOLFBOOT_DIR=)
#   install   - Headers, libraries and wolffdo.pc under PREFIX
#   coverage  - The unit tests under gcov, lcov report in build/coverage/
#   clean     - Remove build artifacts
#
# Everything is built under build/$(CONFIG)/ (CONFIG=host by default), so
# builds with different flags live side by side; every object depends on
# the headers it includes and on the flags it was compiled with.
#
# By default wolfSSL, wolfCOSE and wolfTPM are compiled from the submodules
# with config/user_settings.h; `git submodule update --init` fetches them.
# WOLFSSL_PREFIX=<dir> builds against an installed wolfSSL (5.9.2 or later,
# with its options.h) instead, and WOLFTPM_DIR=<dir> against a wolfTPM build
# tree or install. EXTRA_CFLAGS adds to the wolfFDO flags and, unless
# TP_EXTRA_CFLAGS says otherwise, to the third-party ones; WERROR=1 turns
# warnings into errors.

include sources.mk

CC       ?= cc
AR       ?= ar
CONFIG   ?= host
BUILD     = build
OUT       = $(BUILD)/$(CONFIG)
PREFIX   ?= /usr/local
VERSION   = $(shell sed -n 's/.*LIBWOLFFDO_VERSION_STRING *"\([^"]*\)".*/\1/p' \
              include/wolffdo/version.h)

# Apple clang adds -I/usr/local/include ahead of every -isystem directory, so
# an installed wolfSSL would shadow the submodule: clang takes the wolfSSL and
# wolfTPM headers with -I and treats them as system headers by name instead
ifneq ($(shell $(CC) --version 2>/dev/null | grep -c clang),0)
ISYSTEM  = -I
SYSHDR   = --system-header-prefix=wolfssl/ --system-header-prefix=wolftpm/
else
ISYSTEM  = -isystem
SYSHDR   =
endif

WOLFSSL_SRC    ?= lib/wolfssl
WOLFCOSE_DIR   ?= lib/wolfCOSE
WOLFTPM_SRC    ?= lib/wolfTPM
WOLFCOSE_FLAGS ?= -DWOLFCOSE_ENABLE_DEPRECATED_ALGS -DWOLFCOSE_ENABLE_ES384 \
                  -DWOLFCOSE_ENABLE_EXT_SIGN -DWOLFCOSE_ENABLE_HMAC384 \
                  -DWOLFCOSE_ENABLE_AESCCM -DWOLFCOSE_ENABLE_MLDSA

ifdef WOLFSSL_PREFIX
WOLFSSL_CFLAGS ?= $(ISYSTEM) $(WOLFSSL_PREFIX)/include $(SYSHDR)
WOLFSSL_LIBS   ?= -L$(WOLFSSL_PREFIX)/lib -lwolfssl -Wl,-rpath,$(WOLFSSL_PREFIX)/lib
WOLFSSL_LIB     =
WOLFCOSE_LIB    = $(WOLFCOSE_DIR)/libwolfcose.a
RUN_ENV         = LD_LIBRARY_PATH=$(WOLFSSL_PREFIX)/lib:$$LD_LIBRARY_PATH
PC_REQUIRES     = Requires: wolfssl
PC_CFLAGS       = $(WOLFCOSE_FLAGS)
PC_LIBS         = -lwolffdo_port_posix -lwolffdo -lwolfcose
else
WOLFSSL_CFLAGS ?= -DWOLFSSL_USER_SETTINGS -I./config $(ISYSTEM) $(WOLFSSL_SRC) $(SYSHDR)
WOLFSSL_LIB     = $(OUT)/libwolfssl.a
WOLFSSL_LIBS    = $(WOLFSSL_LIB)
WOLFCOSE_LIB    = $(OUT)/libwolfcose.a
RUN_ENV         =
PC_REQUIRES     =
PC_CFLAGS       = -DWOLFSSL_USER_SETTINGS -I$${includedir}/wolffdo/config \
                  $(WOLFCOSE_FLAGS)
PC_LIBS         = -lwolffdo_port_posix -lwolffdo -lwolfcose -lwolfssl -lm
endif

ifdef WOLFTPM_DIR
WOLFTPM_CFLAGS ?= -I$(WOLFTPM_DIR) -D_DEFAULT_SOURCE
WOLFTPM_LIBS   ?= -L$(WOLFTPM_DIR)/src/.libs -L$(WOLFTPM_DIR)/lib -lwolftpm
WOLFTPM_LIB     =
else
WOLFTPM_CFLAGS ?= -DWOLFFDO_TPM -DWOLFTPM_USER_SETTINGS $(ISYSTEM) $(WOLFTPM_SRC) \
                  -D_DEFAULT_SOURCE
WOLFTPM_LIB     = $(OUT)/libwolftpm.a
WOLFTPM_LIBS    = $(WOLFTPM_LIB)
# TPM=swtpm talks to a simulator on localhost:2321 instead of the SPI part
ifeq ($(TPM),swtpm)
WOLFTPM_CFLAGS += -DWOLFFDO_TPM_SWTPM
WOLFFDO_WOLFTPM_SRC += src/tpm2_swtpm.c
endif
endif

CFLAGS    = -std=c99 -Os -Wall -Wextra -Wpedantic -Wshadow -Wconversion
CFLAGS   += -Wundef -Wmissing-prototypes -Wdeclaration-after-statement
CFLAGS   += -Wformat=2 -Wcast-align -Wvla -Werror=vla
CFLAGS   += -ffunction-sections -fdata-sections
CFLAGS   += -DHAVE_ANONYMOUS_INLINE_AGGREGATES=1
CFLAGS   += -I./include -I$(WOLFCOSE_DIR)/include $(WOLFSSL_CFLAGS)
CFLAGS   += $(WOLFCOSE_FLAGS)
ifdef WERROR
CFLAGS   += -Werror
endif
ifeq ($(BMO),1)
CFLAGS   += -DWOLFFDO_HAVE_BMO
PC_CFLAGS += -DWOLFFDO_HAVE_BMO
endif
override CFLAGS += $(EXTRA_CFLAGS)
LDLIBS   += $(WOLFCOSE_LIB) $(WOLFSSL_LIBS) -lm

# third-party sources: optimized, without the strict warning set;
# TP_EXTRA_CFLAGS lets a sanitizer build treat them differently
TP_EXTRA_CFLAGS ?= $(EXTRA_CFLAGS)
TP_CFLAGS = -O2 -Wall -Wno-unused-parameter -DHAVE_ANONYMOUS_INLINE_AGGREGATES=1 \
            $(WOLFSSL_CFLAGS) $(TP_EXTRA_CFLAGS)

# the flags every object depends on, rewritten only when they change
STAMP = $(OUT)/cflags
$(shell mkdir -p $(OUT); echo '$(CFLAGS) $(TP_CFLAGS)' | cmp -s - $(STAMP) || \
        echo '$(CFLAGS) $(TP_CFLAGS)' > $(STAMP))

WOLFSSL_OBJ   = $(addprefix $(OUT)/wolfssl/,$(WOLFFDO_WOLFSSL_SRC:.c=.o))
WOLFCOSE_SRCS = $(wildcard $(WOLFCOSE_DIR)/src/*.c)
WOLFCOSE_OBJ  = $(patsubst $(WOLFCOSE_DIR)/src/%.c,$(OUT)/wolfcose/%.o,$(WOLFCOSE_SRCS))
WOLFTPM_OBJ   = $(addprefix $(OUT)/wolftpm/,$(WOLFFDO_WOLFTPM_SRC:.c=.o))

SRC       = $(addprefix src/,$(WOLFFDO_CORE_SRC))
OBJ       = $(addprefix $(OUT)/,$(SRC:.c=.o))
LIB_A     = $(OUT)/libwolffdo.a
PORT_SRC  = $(addprefix src/port/,$(WOLFFDO_PORT_POSIX_SRC))
PORT_OBJ  = $(addprefix $(OUT)/,$(PORT_SRC:.c=.o))
PORT_LIB  = $(OUT)/libwolffdo_port_posix.a
TPM_PORT_SRC = $(addprefix src/port/,$(WOLFFDO_PORT_TPM_SRC))
TPM_PORT_OBJ = $(addprefix $(OUT)/,$(TPM_PORT_SRC:.c=.o))

TEST_SRC  = tests/test_main.c tests/test_cbor.c tests/test_types.c \
            tests/test_crypto.c tests/test_cred.c \
            tests/test_eat.c tests/test_kex.c \
            tests/test_di.c tests/test_to1.c tests/test_to2.c tests/test_rv.c tests/test_rsa.c \
            tests/test_flow.c tests/test_net_tls.c tests/test_port.c tests/test_bmo.c \
            tests/mock_owner.c
TEST_OBJ  = $(addprefix $(OUT)/,$(TEST_SRC:.c=.o))
TEST_BIN  = tests/wolffdo_test
EX_OBJ    = $(OUT)/examples/common.o

# the library objects export the API only
$(OBJ) $(PORT_OBJ) $(TPM_PORT_OBJ): CFLAGS += -fvisibility=hidden -DBUILDING_WOLFFDO

all: $(LIB_A) $(PORT_LIB)

$(LIB_A): $(OBJ)
	$(AR) rcs $@ $^

$(PORT_LIB): $(PORT_OBJ)
	$(AR) rcs $@ $^

ifdef WOLFSSL_PREFIX
$(WOLFCOSE_LIB):
	$(MAKE) -C $(WOLFCOSE_DIR) libwolfcose.a WOLFSSL_PREFIX=$(WOLFSSL_PREFIX) \
	    WOLFSSL_CFLAGS="$(WOLFSSL_CFLAGS)" WOLFSSL_LIBS="$(WOLFSSL_LIBS)" \
	    EXTRA_CFLAGS="$(WOLFCOSE_FLAGS)"
else
SETTINGS_DEP = config/user_settings.h

$(OUT)/wolfssl/%.o: $(WOLFSSL_SRC)/%.c $(STAMP) $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(TP_CFLAGS) -MMD -MP -c $< -o $@

$(WOLFSSL_LIB): $(WOLFSSL_OBJ)
	$(AR) rcs $@ $^

$(OUT)/wolfcose/%.o: $(WOLFCOSE_DIR)/src/%.c $(STAMP) $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(TP_CFLAGS) -I$(WOLFCOSE_DIR)/include $(WOLFCOSE_FLAGS) -MMD -MP -c $< -o $@

$(WOLFCOSE_LIB): $(WOLFCOSE_OBJ)
	$(AR) rcs $@ $^
endif

$(OUT)/wolftpm/%.o: $(WOLFTPM_SRC)/%.c $(STAMP) $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(TP_CFLAGS) $(WOLFTPM_CFLAGS) -MMD -MP -c $< -o $@

$(WOLFTPM_LIB): $(WOLFTPM_OBJ)
	$(AR) rcs $@ $^

$(OUT)/%.o: %.c $(STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

-include $(shell find $(OUT) -name '*.d' 2>/dev/null)

$(TEST_BIN): $(TEST_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) $(TEST_OBJ) $(PORT_LIB) $(LIB_A) $(LDLIBS) -o $@

DI_BIN    = examples/di
$(DI_BIN): $(OUT)/examples/di.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) $(OUT)/examples/di.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(LDLIBS) -o $@

TO1_BIN   = examples/to1
$(TO1_BIN): $(OUT)/examples/to1.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) $(OUT)/examples/to1.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(LDLIBS) -o $@

ONBOARD_BIN = examples/onboard
$(ONBOARD_BIN): $(OUT)/examples/onboard.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) $(OUT)/examples/onboard.o $(EX_OBJ) $(PORT_LIB) $(LIB_A) $(LDLIBS) -o $@

examples: $(DI_BIN) $(TO1_BIN) $(ONBOARD_BIN)

TPM_BIN      = examples/fdo_tpm
$(TPM_PORT_OBJ) $(OUT)/examples/fdo_tpm.o $(OUT)/tests/test_tpm.o: CFLAGS += $(WOLFTPM_CFLAGS)
$(TPM_BIN): $(OUT)/examples/fdo_tpm.o $(EX_OBJ) $(TPM_PORT_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB) $(WOLFTPM_LIB)
	$(CC) $(CFLAGS) $(OUT)/examples/fdo_tpm.o $(EX_OBJ) $(TPM_PORT_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFTPM_LIBS) $(LDLIBS) -o $@

tpm: $(TPM_BIN)

# the TPM backend against the mock Owner, on a machine with a TPM
TPM_TEST_BIN = tests/wolffdo_tpm_test
$(TPM_TEST_BIN): $(OUT)/tests/test_tpm.o $(OUT)/tests/mock_owner.o $(TPM_PORT_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB) $(WOLFTPM_LIB)
	$(CC) $(CFLAGS) $(OUT)/tests/test_tpm.o $(OUT)/tests/mock_owner.o $(TPM_PORT_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFTPM_LIBS) $(LDLIBS) -o $@

check-tpm: $(TPM_TEST_BIN)
	$(RUN_ENV) ./$(TPM_TEST_BIN)

# the wolfIP transport against the mock Owner over two wolfIP stacks in one
# process; WOLFIP is a wolfIP tree, tests/wolfip/config.h its configuration
WOLFIP_CFLAGS = -Itests/wolfip -isystem $(WOLFIP)
WIP_TEST_BIN  = tests/wolffdo_wolfip_test
WIP_OBJ       = $(OUT)/tests/test_wolfip.o $(OUT)/tests/mock_owner.o \
                $(OUT)/src/port/net_wolfip.o $(OUT)/wolfip/wolfip.o \
                $(OUT)/wolfip/wolfssl_io.o
$(OUT)/tests/test_wolfip.o $(OUT)/src/port/net_wolfip.o: CFLAGS += $(WOLFIP_CFLAGS)
# wolfip.h declares its wolfSSL I/O callbacks under WOLFSSL_WOLFIP
$(OUT)/tests/test_wolfip.o: CFLAGS += -DWOLFSSL_WOLFIP
$(OUT)/wolfip/wolfip.o: $(WOLFIP)/src/wolfip.c tests/wolfip/config.h $(STAMP)
	@test -f $(WOLFIP)/src/wolfip.c || \
	    { echo "WOLFIP=$(WOLFIP) is not a wolfIP tree"; exit 1; }
	@mkdir -p $(dir $@)
	$(CC) $(TP_CFLAGS) $(WOLFIP_CFLAGS) -c $< -o $@
$(OUT)/wolfip/wolfssl_io.o: $(WOLFIP)/src/port/wolfssl_io.c tests/wolfip/config.h $(STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(TP_CFLAGS) $(WOLFIP_CFLAGS) -DWOLFSSL_WOLFIP -c $< -o $@
$(WIP_TEST_BIN): $(WIP_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) $(WIP_OBJ) $(PORT_LIB) $(LIB_A) $(LDLIBS) -o $@

check-wolfip: $(WIP_TEST_BIN)
	$(RUN_ENV) ./$(WIP_TEST_BIN)

# wolfBoot sink: WOLFBOOT_DIR is a built wolfBoot tree (simulator target
# here, other targets supply their own HAL objects).
WOLFBOOT_CFLAGS ?= -I$(WOLFBOOT_DIR)/include -DARCH_SIM -DTARGET_sim \
                   -DWOLFBOOT_HASH_SHA256 -DIMAGE_HEADER_SIZE=256 -D_DEFAULT_SOURCE
WOLFBOOT_OBJS   ?= $(WOLFBOOT_DIR)/hal/sim.o $(WOLFBOOT_DIR)/test-app/libwolfboot.o
WB_BIN           = examples/onboard_wolfboot
WB_SINK_OBJ      = $(OUT)/src/port/sink_wolfboot.o
$(WB_SINK_OBJ) $(OUT)/examples/onboard_wolfboot.o: CFLAGS += $(WOLFBOOT_CFLAGS)
$(WB_BIN): $(OUT)/examples/onboard_wolfboot.o $(EX_OBJ) $(WB_SINK_OBJ) $(PORT_LIB) $(LIB_A) $(WOLFCOSE_LIB) $(WOLFSSL_LIB)
	$(CC) $(CFLAGS) -no-pie $(OUT)/examples/onboard_wolfboot.o $(EX_OBJ) $(WB_SINK_OBJ) $(PORT_LIB) $(WOLFBOOT_OBJS) $(LIB_A) $(LDLIBS) -o $@

wolfboot:
	@test -n "$(WOLFBOOT_DIR)" || \
	    { echo "WOLFBOOT_DIR= names a built wolfBoot simulator tree"; exit 1; }
	@test -f $(WOLFBOOT_DIR)/include/wolfboot/wolfboot.h || \
	    { echo "WOLFBOOT_DIR=$(WOLFBOOT_DIR) is not a wolfBoot tree"; exit 1; }
	$(MAKE) $(WB_BIN)

check: $(TEST_BIN)
	$(RUN_ENV) ./$(TEST_BIN)

# install: the wolfFDO headers and libraries, wolfCOSE, and in the
# submodule build the wolfSSL library, headers and user_settings.h it was
# built with, so that `pkg-config --cflags --libs wolffdo` compiles and
# links an application
PC_FILE = $(OUT)/wolffdo.pc
$(PC_FILE): wolffdo.pc.in include/wolffdo/version.h $(STAMP)
	sed -e 's|@PREFIX@|$(PREFIX)|g' -e 's|@VERSION@|$(VERSION)|g' \
	    -e 's|@CFLAGS@|$(PC_CFLAGS)|g' -e 's|@LIBS@|$(PC_LIBS)|g' \
	    -e 's|@REQUIRES@|$(PC_REQUIRES)|g' $< > $@

install: $(LIB_A) $(PORT_LIB) $(WOLFCOSE_LIB) $(WOLFSSL_LIB) $(PC_FILE)
	install -d $(DESTDIR)$(PREFIX)/lib/pkgconfig \
	    $(DESTDIR)$(PREFIX)/include/wolffdo/port \
	    $(DESTDIR)$(PREFIX)/include/wolfcose
	install -m 644 $(LIB_A) $(PORT_LIB) $(WOLFCOSE_LIB) $(DESTDIR)$(PREFIX)/lib
	install -m 644 include/wolffdo/*.h $(DESTDIR)$(PREFIX)/include/wolffdo
	install -m 644 include/wolffdo/port/*.h $(DESTDIR)$(PREFIX)/include/wolffdo/port
	install -m 644 $(WOLFCOSE_DIR)/include/wolfcose/*.h $(DESTDIR)$(PREFIX)/include/wolfcose
ifndef WOLFSSL_PREFIX
	install -d $(DESTDIR)$(PREFIX)/include/wolffdo/config \
	    $(DESTDIR)$(PREFIX)/include/wolfssl/wolfcrypt
	install -m 644 $(WOLFSSL_LIB) $(DESTDIR)$(PREFIX)/lib
	install -m 644 config/user_settings.h $(DESTDIR)$(PREFIX)/include/wolffdo/config
	install -m 644 $(WOLFSSL_SRC)/wolfssl/*.h $(DESTDIR)$(PREFIX)/include/wolfssl
	install -m 644 $(WOLFSSL_SRC)/wolfssl/wolfcrypt/*.h $(DESTDIR)$(PREFIX)/include/wolfssl/wolfcrypt
endif
	install -m 644 $(PC_FILE) $(DESTDIR)$(PREFIX)/lib/pkgconfig

# line coverage of src/ from the unit tests: build/coverage/lcov.info and
# an HTML report when genhtml is there
coverage:
	$(MAKE) CONFIG=coverage EXTRA_CFLAGS="--coverage -O0 -g" check
	lcov --capture --directory $(BUILD)/coverage --output-file $(BUILD)/coverage/all.info \
	    --rc branch_coverage=1 --ignore-errors inconsistent,unused >/dev/null
	lcov --extract $(BUILD)/coverage/all.info "$(CURDIR)/src/*" --output-file $(BUILD)/coverage/lcov.info \
	    --rc branch_coverage=1 --ignore-errors inconsistent,unused >/dev/null
	lcov --summary $(BUILD)/coverage/lcov.info --rc branch_coverage=1 \
	    --ignore-errors inconsistent
	-genhtml $(BUILD)/coverage/lcov.info --output-directory $(BUILD)/coverage/html \
	    --branch-coverage >/dev/null 2>&1

# the API reference from the public headers (docs/Doxyfile) into docs/html;
# doc-check fails on any Doxygen warning, an undocumented function included
doc:
	doxygen docs/Doxyfile

doc-check:
	( cat docs/Doxyfile; echo 'WARN_AS_ERROR = FAIL_ON_WARNINGS' ) | doxygen -

clean:
	rm -rf $(BUILD) docs/html $(TEST_BIN) $(TPM_TEST_BIN) $(WIP_TEST_BIN) $(DI_BIN) $(TO1_BIN) $(ONBOARD_BIN) $(TPM_BIN) $(WB_BIN)
	$(MAKE) -C $(WOLFCOSE_DIR) clean >/dev/null 2>&1 || true

.PHONY: all check check-tpm check-wolfip examples tpm wolfboot install coverage doc \
        doc-check clean
