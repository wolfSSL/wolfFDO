# wolfFDO device agent for the NUCLEO-H563ZI (STM32H563ZI, Cortex-M33)
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Builds the agent, wolfCOSE, the wolfCrypt subset, wolfIP with its STM32
# Ethernet driver and the board code into the non-secure application that
# wolfBoot (config/examples/stm32h5.config, TZEN=1) launches at 0x08060000,
# then signs it with the wolfBoot key tools.
#
#   make WOLFIP=~/GitHub/wolfip WOLFBOOT=~/GitHub/wolfboot
#   make ... EXTRA_CFLAGS='-DWOLFFDO_SERVER_HOST=\"<server ip>\"'
#   make ... VERSION=2  (the image fdo.download delivers for the update test)
#   make ... VERSION=3 EXTRA_CFLAGS=-DWOLFFDO_NO_CONFIRM   (rollback test)
#   make ... flash      (STM32_Programmer_CLI, STLINK_SN selects the probe)
#   make ... TLS=1 EXTRA_CFLAGS='-DWOLFFDO_TLS_PIN=\"<sha256 of the DER cert>\"'
#                       (TLS to the servers, built in build_tls/; add
#                       -DWOLFFDO_SERVER_TLS for DI over TLS)
#   make ... BMO=1      (also take a firmware image through fdo.bmo, built
#                       in build_bmo/)

include $(dir $(lastword $(MAKEFILE_LIST)))../../sources.mk

CROSS     ?= arm-none-eabi-
CC         = $(CROSS)gcc
OBJCOPY    = $(CROSS)objcopy
SIZE       = $(CROSS)size
TOP        = ../..
WOLFSSL   ?= $(TOP)/lib/wolfssl
WOLFCOSE  ?= $(TOP)/lib/wolfCOSE
WOLFIP    ?=
WOLFBOOT  ?=
WOLFIP_PORT = $(WOLFIP)/src/port/stm32h563
TLS       ?= 0
BMO       ?= 0
OUT        = build$(if $(filter 1,$(TLS)),_tls,)$(if $(filter 1,$(BMO)),_bmo,)
IMAGE_HEADER_SIZE ?= 1024
BOOT_ADDR  ?= 0x08060000
STLINK_SN  ?=

CFLAGS  = -mcpu=cortex-m33 -mthumb -Os -std=c99 -Wall -Wextra
CFLAGS += -ffunction-sections -fdata-sections -fstack-usage -g
CFLAGS += -DWOLFSSL_USER_SETTINGS -DHAVE_ANONYMOUS_INLINE_AGGREGATES=1
CFLAGS += -DSTM32H5 -DTZEN_ENABLED=1 -D_DEFAULT_SOURCE
CFLAGS += -I. -I$(TOP)/config -I$(TOP)/include -I$(WOLFCOSE)/include
CFLAGS += -isystem $(WOLFSSL)
# the wolfFDO objects take the strict set of the host build
FDO_CFLAGS = -Wpedantic -Wshadow -Wconversion -Wundef -Wmissing-prototypes \
             -Wdeclaration-after-statement -Wformat=2 -Wcast-align -Wvla \
             -Werror=vla -Wstack-usage=2560
CFLAGS += -isystem $(WOLFIP) -isystem $(WOLFIP)/src/port/stm32
# wolfBoot headers for the non-secure side: the partition layout of
# stm32h5.config and the secure gateway (import library below)
CFLAGS += -isystem $(WOLFBOOT)/include -DTZEN=1 -DTARGET_stm32h5 -DWOLFBOOT_SIGN_ECC256
CFLAGS += -DWOLFBOOT_HASH_SHA256 -DIMAGE_HEADER_SIZE=$(IMAGE_HEADER_SIZE)
CFLAGS += -DNVM_FLASH_WRITEONCE -DWOLFFDO_SINK_WOLFBOOT_NSC
CFLAGS += $(EXTRA_CFLAGS)
LDFLAGS = -mcpu=cortex-m33 -mthumb -nostdlib -T $(WOLFIP_PORT)/target_tzen.ld
LDFLAGS += -Wl,--gc-sections -Wl,-Map=$(OUT)/wolffdo_h563.map

FDO_SRC   = $(addprefix $(TOP)/src/,$(WOLFFDO_CORE_SRC)) \
            $(addprefix $(TOP)/src/port/,$(WOLFFDO_PORT_EMBEDDED_SRC))
COSE_SRC  = $(wildcard $(WOLFCOSE)/src/*.c)
WC_NAMES  = aes asn coding ecc error hash hmac logging memory random \
            sha256 sha512 sp_c32 sp_int wolfmath wc_port
# TLS=1: the TLS 1.3 client with net_tls.c over the wolfIP transport;
# wolfSSL then allocates from the newlib heap (_sbrk in the wolfIP port)
SSL_NAMES =
ifeq ($(TLS),1)
CFLAGS    += -DWOLFFDO_CORTEXM_TLS
FDO_SRC   += $(TOP)/src/port/net_tls.c
WC_NAMES  += kdf
SSL_NAMES  = ssl internal keys tls tls13 wolfio
endif
ifeq ($(BMO),1)
CFLAGS    += -DWOLFFDO_HAVE_BMO
endif
WC_SRC    = $(addprefix $(WOLFSSL)/wolfcrypt/src/,$(addsuffix .c,$(WC_NAMES)))
IP_SRC    = $(WOLFIP)/src/wolfip.c $(WOLFIP)/src/port/stm32/stm32_eth.c
PORT_SRC  = $(WOLFIP_PORT)/startup.c $(WOLFIP_PORT)/ivt.c \
            $(WOLFIP_PORT)/syscalls.c
APP_SRC   = main.c h5_board.c h5_flash.c

FDO_OBJ   = $(patsubst $(TOP)/%.c,$(OUT)/fdo/%.o,$(FDO_SRC))
COSE_OBJ  = $(patsubst $(WOLFCOSE)/src/%.c,$(OUT)/cose/%.o,$(COSE_SRC))
WC_OBJ    = $(addprefix $(OUT)/wolfcrypt/,$(addsuffix .o,$(WC_NAMES)))
SSL_OBJ   = $(addprefix $(OUT)/wolfssl/,$(addsuffix .o,$(SSL_NAMES)))
IP_OBJ    = $(patsubst $(WOLFIP)/%.c,$(OUT)/wolfip/%.o,$(IP_SRC))
PORT_OBJ  = $(patsubst $(WOLFIP_PORT)/%.c,$(OUT)/port/%.o,$(PORT_SRC))
APP_OBJ   = $(patsubst %.c,$(OUT)/app/%.o,$(APP_SRC))
NSC_LIB   = $(WOLFBOOT)/src/wolfboot_tz_nsc.o
OBJS      = $(APP_OBJ) $(FDO_OBJ) $(COSE_OBJ) $(WC_OBJ) $(SSL_OBJ) $(IP_OBJ) \
            $(PORT_OBJ)
VERSION  ?= 1

ELF       = $(OUT)/wolffdo_h563.elf
BIN       = $(OUT)/wolffdo_h563.bin
SIGNED    = $(OUT)/wolffdo_h563_v$(VERSION)_signed.bin
SIGN_KEY  = $(WOLFBOOT)/wolfboot_signing_private_key.der

all: trees $(SIGNED) size

# the two trees this build borrows from must be where they are said to be
trees:
	@test -f $(WOLFIP)/src/wolfip.c || \
	    { echo "WOLFIP=$(WOLFIP) is not a wolfIP tree"; exit 1; }
	@test -f $(WOLFBOOT)/include/wolfboot/wolfboot.h || \
	    { echo "WOLFBOOT=$(WOLFBOOT) is not a wolfBoot tree"; exit 1; }

$(OUT)/fdo/%.o: $(TOP)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(FDO_CFLAGS) -MMD -MP -c $< -o $@

# the configuration headers reach the third-party sources through a system
# header, which -MMD does not record
SETTINGS_DEP = user_settings.h $(TOP)/config/user_settings_cortexm.h

$(OUT)/cose/%.o: $(WOLFCOSE)/src/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

$(OUT)/wolfcrypt/%.o: $(WOLFSSL)/wolfcrypt/src/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

$(OUT)/wolfssl/%.o: $(WOLFSSL)/src/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

$(OUT)/wolfip/%.o: $(WOLFIP)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter -c $< -o $@

$(OUT)/port/%.o: $(WOLFIP_PORT)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

$(OUT)/app/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

$(ELF): $(OBJS) $(NSC_LIB)
	$(CC) $(LDFLAGS) $(OBJS) $(NSC_LIB) -Wl,--start-group -lc -lm -lgcc -lnosys -Wl,--end-group -o $@

$(BIN): $(ELF)
	$(OBJCOPY) -O binary $< $@

$(SIGNED): $(BIN) $(SIGN_KEY)
	IMAGE_HEADER_SIZE=$(IMAGE_HEADER_SIZE) $(WOLFBOOT)/tools/keytools/sign \
	    --ecc256 --sha256 $(BIN) $(SIGN_KEY) $(VERSION)

size: $(ELF)
	@$(SIZE) $(ELF)

flash: $(SIGNED)
	STM32_Programmer_CLI -c port=SWD $(if $(STLINK_SN),sn=$(STLINK_SN),) mode=UR \
	    -w $(SIGNED) $(BOOT_ADDR) -v -rst

clean:
	rm -rf $(OUT)

-include $(FDO_OBJ:.o=.d) $(APP_OBJ:.o=.d)

.PHONY: all trees size flash clean
