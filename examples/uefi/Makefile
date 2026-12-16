# wolfFDO device agent as a UEFI application (x86_64, gnu-efi)
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Builds the agent, wolfCOSE and the wolfCrypt subset into wolffdo.efi, and
# hello.efi, the image the interop test delivers through fdo.bmo.
#
#   make                                 (gnu-efi from /usr/lib, /usr/include/efi)
#   make EXTRA_CFLAGS='-DWOLFFDO_SERVER_HOST=\"<server ip>\"'
#   make POWEROFF=1                      (power off at the end, for QEMU)
#   make run                             (QEMU + OVMF, user networking)
#   make reset                           (a new device: drops build/vars.fd)

include $(dir $(lastword $(MAKEFILE_LIST)))../../sources.mk

CC         = gcc
LD         = ld
OBJCOPY    = objcopy
SIZE       = size
TOP        = ../..
WOLFSSL   ?= $(TOP)/lib/wolfssl
WOLFCOSE  ?= $(TOP)/lib/wolfCOSE
GNUEFI_INC ?= /usr/include/efi
GNUEFI_LIB ?= /usr/lib
OVMF_CODE ?= /usr/share/OVMF/OVMF_CODE_4M.fd
OVMF_VARS ?= /usr/share/OVMF/OVMF_VARS_4M.fd
POWEROFF  ?= 0
OUT        = build
ifeq ($(strip $(OUT)),)
$(error OUT must name a build directory)
endif

CFLAGS  = -O2 -std=gnu99 -Wall -Wextra -g
CFLAGS += -fpic -ffreestanding -fno-stack-protector -fno-stack-check
CFLAGS += -fshort-wchar -mno-red-zone -maccumulate-outgoing-args
CFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0
# not a Linux process: keeps wolfCrypt off its POSIX helpers
CFLAGS += -U__linux__ -U__linux -Ulinux -U__gnu_linux__ -U__unix__ -U__unix -Uunix
CFLAGS += -DGNU_EFI_USE_MS_ABI -DWOLFSSL_USER_SETTINGS
CFLAGS += -I. -I$(TOP)/config -I$(TOP)/include -I$(WOLFCOSE)/include
CFLAGS += -isystem $(WOLFSSL) -isystem $(GNUEFI_INC) \
          -isystem $(GNUEFI_INC)/x86_64
ifeq ($(POWEROFF),1)
CFLAGS += -DWOLFFDO_EFI_POWEROFF
endif
CFLAGS += -DWOLFFDO_HAVE_BMO
CFLAGS += $(EXTRA_CFLAGS)
# the wolfFDO objects take the strict set of the host build
FDO_CFLAGS = -Wpedantic -Wshadow -Wconversion -Wundef -Wmissing-prototypes \
             -Wdeclaration-after-statement -Wformat=2 -Wcast-align -Wvla \
             -Werror=vla
LDS     = $(GNUEFI_LIB)/elf_x86_64_efi.lds
LIBGCC  = $(shell $(CC) -print-libgcc-file-name)
LDFLAGS = -nostdlib -shared -Bsymbolic --no-undefined -L$(GNUEFI_LIB) \
          -T $(LDS)
LIBS    = -lgnuefi -lefi $(LIBGCC)
CRT0    = $(GNUEFI_LIB)/crt0-efi-x86_64.o
LINK_DEP = $(CRT0) $(LDS) $(GNUEFI_LIB)/libgnuefi.a $(GNUEFI_LIB)/libefi.a \
           $(LIBGCC) $(FLAGS_STAMP)
SECTIONS = -j .text -j .sdata -j .data -j .rodata -j .dynamic -j .dynsym \
           -j .rel -j .rela -j .reloc

FDO_SRC   = $(addprefix $(TOP)/src/,$(WOLFFDO_CORE_SRC)) \
            $(addprefix $(TOP)/src/port/,key_sw.c net_efi_tcp4.c \
                                         cred_efivar.c sink_efi_image.c)
COSE_SRC  = $(wildcard $(WOLFCOSE)/src/*.c)
WC_NAMES  = aes asn coding ecc error hash hmac logging memory random \
            sha256 sha512 sp_c32 sp_int wolfmath wc_port
WC_SRC    = $(addprefix $(WOLFSSL)/wolfcrypt/src/,$(addsuffix .c,$(WC_NAMES)))
APP_SRC   = main.c efi_libc.c

FDO_OBJ   = $(patsubst $(TOP)/%.c,$(OUT)/fdo/%.o,$(FDO_SRC))
COSE_OBJ  = $(patsubst $(WOLFCOSE)/src/%.c,$(OUT)/cose/%.o,$(COSE_SRC))
WC_OBJ    = $(addprefix $(OUT)/wolfcrypt/,$(addsuffix .o,$(WC_NAMES)))
APP_OBJ   = $(patsubst %.c,$(OUT)/app/%.o,$(APP_SRC))
OBJS      = $(APP_OBJ) $(FDO_OBJ) $(COSE_OBJ) $(WC_OBJ)

all: $(OUT)/wolffdo.efi $(OUT)/hello.efi

# rewritten only when the flags change (server host or port, POWEROFF), so
# that a change rebuilds every object of this output directory; the flags
# go through the environment, which keeps their quoting and spacing
export WOLFFDO_EFI_FLAGS = $(CC) $(CFLAGS) $(FDO_CFLAGS) $(LD) $(LDFLAGS) \
                          $(CRT0) $(LIBS)
FLAGS_STAMP = $(OUT)/cflags.stamp

$(FLAGS_STAMP): FORCE
	@mkdir -p $(dir $@)
	@printf '%s\n' "$$WOLFFDO_EFI_FLAGS" | cmp -s - $@ || \
	    printf '%s\n' "$$WOLFFDO_EFI_FLAGS" > $@

# -MD, not -MMD: wolfSSL and gnu-efi are system include directories here
SETTINGS_DEP = $(FLAGS_STAMP)
DEPFLAGS     = -MD -MP

$(OUT)/fdo/%.o: $(TOP)/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(FDO_CFLAGS) $(DEPFLAGS) -c $< -o $@

$(OUT)/cose/%.o: $(WOLFCOSE)/src/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter $(DEPFLAGS) -c $< -o $@

$(OUT)/wolfcrypt/%.o: $(WOLFSSL)/wolfcrypt/src/%.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -Wno-unused-parameter $(DEPFLAGS) -c $< -o $@

$(OUT)/app/%.o: %.c $(SETTINGS_DEP)
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(DEPFLAGS) -c $< -o $@

$(OUT)/wolffdo.so: $(OBJS) $(LINK_DEP)
	$(LD) $(LDFLAGS) $(CRT0) $(OBJS) -o $@ $(LIBS)

$(OUT)/hello.so: $(OUT)/app/hello.o $(LINK_DEP)
	$(LD) $(LDFLAGS) $(CRT0) $< -o $@ $(LIBS)

$(OUT)/%.efi: $(OUT)/%.so
	$(OBJCOPY) $(SECTIONS) --target=efi-app-x86_64 --subsystem=10 $< $@

size: $(OUT)/wolffdo.efi
	@$(SIZE) $(OUT)/wolffdo.so
	@ls -l $(OUT)/wolffdo.efi

# boots wolffdo.efi from a directory ESP with a private copy of the UEFI
# variable store, so the credential survives from one run to the next
run: $(OUT)/wolffdo.efi
	@mkdir -p $(OUT)/esp/EFI/BOOT
	cp $(OUT)/wolffdo.efi $(OUT)/esp/EFI/BOOT/BOOTX64.EFI
	@test -f $(OUT)/vars.fd || install -m 0600 $(OVMF_VARS) $(OUT)/vars.fd
	qemu-system-x86_64 -machine q35 -m 512 -nographic -no-reboot \
	    -drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
	    -drive if=pflash,format=raw,file=$(OUT)/vars.fd \
	    -drive format=raw,file=fat:rw:$(OUT)/esp \
	    -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
	    -object rng-random,id=rng0,filename=/dev/urandom \
	    -device virtio-rng-pci,rng=rng0

# keeps vars.fd, the device key and credential of the simulated device
clean:
	rm -rf $(OUT)/app $(OUT)/fdo $(OUT)/cose $(OUT)/wolfcrypt $(OUT)/esp
	rm -f $(OUT)/wolffdo.so $(OUT)/wolffdo.efi $(OUT)/hello.so \
	    $(OUT)/hello.efi $(FLAGS_STAMP)

reset:
	rm -f $(OUT)/vars.fd

-include $(OBJS:.o=.d) $(OUT)/app/hello.d

FORCE:

.PHONY: all size run clean reset FORCE
