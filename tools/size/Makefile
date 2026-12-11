# Footprint build for wolfFDO on Cortex-M
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Cross-compiles the agent, wolfCOSE and the wolfCrypt sources it needs
# with arm-none-eabi-gcc -Os and links the reference application in
# main.c with --gc-sections. Prints the per-component totals and the
# retained size of the linked image.
#
#   make -C tools/size report
#   make -C tools/size report ES384=1
#   make -C tools/size report DELEGATE=1
#   make -C tools/size report BMO=1
#   make -C tools/size report PROTO11=1
#   make -C tools/size report CSR=1
#   make -C tools/size report NOSHA384=1   (no fdo.download, SHA-256 only)
#   make -C tools/size report CPU=cortex-m4
#   WOLFSSL_SRC names another wolfSSL tree than the submodule in lib/.
#
# Each combination of knobs builds under its own build-<profile> directory
# and every object depends on the flags it was compiled with, so a report
# never mixes objects from two profiles. FDO 1.1 is off unless PROTO11=1,
# as on the shipped targets; CSR=1 adds the certificate request the
# manufacturer examples send in DeviceMfgInfo.

include $(dir $(lastword $(MAKEFILE_LIST)))../../sources.mk

CROSS      ?= arm-none-eabi-
CC          = $(CROSS)gcc
SIZE        = $(CROSS)size
NM          = $(CROSS)nm
CPU        ?= cortex-m33
TOP         = ../..
WOLFSSL_SRC ?= $(TOP)/lib/wolfssl
WOLFCOSE    = $(TOP)/lib/wolfCOSE
PROFILE     = $(if $(ES384),es384,es256)$(if $(DELEGATE),-delegate)$(if $(PROTO11),-proto11)$(if $(CSR),-csr)$(if $(NOSHA384),-nosha384)$(if $(BMO),-bmo)
OUT         = build-$(PROFILE)

CFLAGS  = -mcpu=$(CPU) -mthumb -Os -std=c99 -Wall -Wextra
CFLAGS += -ffunction-sections -fdata-sections -fstack-usage -MMD -MP
CFLAGS += -DWOLFSSL_USER_SETTINGS -DHAVE_ANONYMOUS_INLINE_AGGREGATES=1
# newlib declares strcasecmp, which wolfCrypt uses, only outside strict C99
CFLAGS += -D_DEFAULT_SOURCE
CFLAGS += -I. -I$(TOP)/config -I$(TOP)/include -I$(WOLFCOSE)/include
CFLAGS += -isystem $(WOLFSSL_SRC)
# the wolfFDO objects take the strict set of the host build
FDO_CFLAGS = -Wpedantic -Wshadow -Wconversion -Wundef -Wmissing-prototypes \
             -Wdeclaration-after-statement -Wformat=2 -Wcast-align -Wvla \
             -Werror=vla -Wstack-usage=2560
ifdef ES384
CFLAGS += -DWOLFFDO_SIZE_ES384
endif
ifdef DELEGATE
CFLAGS += -DWOLFFDO_SIZE_DELEGATE
WC_EXTRA = signature
endif
ifndef PROTO11
CFLAGS += -DWOLFFDO_NO_PROTO_11
endif
ifdef CSR
CFLAGS += -DWOLFFDO_SIZE_CSR
endif
ifdef NOSHA384
CFLAGS += -DWOLFFDO_SIZE_NOSHA384
endif
ifdef BMO
CFLAGS += -DWOLFFDO_HAVE_BMO
endif
CFLAGS += $(EXTRA_CFLAGS)

# the flags every object depends on, rewritten only when they change
STAMP   = $(OUT)/cflags
$(shell mkdir -p $(OUT); echo '$(CFLAGS)' | cmp -s - $(STAMP) || echo '$(CFLAGS)' > $(STAMP))
LDFLAGS = -mcpu=$(CPU) -mthumb -specs=nano.specs -specs=nosys.specs
LDFLAGS += -Wl,--gc-sections -Wl,-Map=$(OUT)/wolffdo_size.map

FDO_SRC   = $(addprefix $(TOP)/src/,$(WOLFFDO_CORE_SRC))
COSE_SRC  = $(wildcard $(WOLFCOSE)/src/*.c)
WC_NAMES  = aes asn coding ecc error hash hmac logging memory random \
            sha256 sha512 sp_c32 sp_int wolfmath wc_port $(WC_EXTRA)
WC_SRC    = $(addprefix $(WOLFSSL_SRC)/wolfcrypt/src/,$(addsuffix .c,$(WC_NAMES)))

FDO_OBJ   = $(patsubst $(TOP)/src/%.c,$(OUT)/fdo/%.o,$(FDO_SRC))
COSE_OBJ  = $(patsubst $(WOLFCOSE)/src/%.c,$(OUT)/cose/%.o,$(COSE_SRC))
WC_OBJ    = $(addprefix $(OUT)/wolfcrypt/,$(addsuffix .o,$(WC_NAMES)))
APP_OBJ   = $(OUT)/app/main.o
ELF       = $(OUT)/wolffdo_size.elf

all: $(ELF) report

$(OUT)/fdo/%.o: $(TOP)/src/%.c $(STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(FDO_CFLAGS) -c $< -o $@

# the configuration headers reach the third-party sources through a system
# header, which -MMD does not record
SETTINGS_DEP = user_settings.h $(TOP)/config/user_settings_cortexm.h

$(OUT)/cose/%.o: $(WOLFCOSE)/src/%.c $(STAMP) $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

$(OUT)/wolfcrypt/%.o: $(WOLFSSL_SRC)/wolfcrypt/src/%.c $(STAMP) $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/app/%.o: %.c $(STAMP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(ELF): $(FDO_OBJ) $(COSE_OBJ) $(WC_OBJ) $(APP_OBJ)
	$(CC) $(LDFLAGS) $^ -o $@

-include $(FDO_OBJ:.o=.d) $(COSE_OBJ:.o=.d) $(WC_OBJ:.o=.d) $(APP_OBJ:.o=.d)

report: $(ELF)
	@echo "=== profile $(PROFILE), $(CPU), $$($(CC) --version | head -1) ==="
	@echo "=== object totals (text data bss), not garbage collected ==="
	@echo "wolfFDO:";   $(SIZE) -t $(FDO_OBJ)  | tail -1
	@echo "wolfCOSE:";  $(SIZE) -t $(COSE_OBJ) | tail -1
	@echo "wolfCrypt:"; $(SIZE) -t $(WC_OBJ)   | tail -1
	@echo "=== linked image, --gc-sections ==="
	@$(SIZE) $(ELF)
	@echo "=== retained per component (from the map) ==="
	@python3 -I mapsum.py $(OUT)/wolffdo_size.map
	@echo "=== context sizes ==="
	@$(NM) -S --radix=d $(APP_OBJ) | grep "sizeof_" | awk '{printf "%-28s %s\n", $$4, $$2}'
	@echo "=== largest stack frames ==="
	@cat $(OUT)/*/*.su | sort -t'	' -k2 -n -r | head -12

# the figures of this profile as BUDGET lines, and the check against them
TOL ?= 0
budget: $(ELF)
	@$(MAKE) -s report | python3 -I budget.py

check-budget: $(ELF)
	@$(MAKE) -s report | python3 -I budget.py --check BUDGET --tol $(TOL)

clean:
	rm -rf build-*

.PHONY: all report budget check-budget clean
