# The signer for the Raspberry Pi Zero W, as a shared library for the app on CPython:
# native/'s sources, with the SLH-DSA signing of slh_fast.c, its ARM assembly, and the
# GPU code in this folder. scripts/build_pi.sh runs it in seedsigner-raspi-lvgl's SDK
# image (SeedSigner OS's cross compiler and sysroot), after scripts/fetch_deps.sh.
#
#   make                 build/pi0w/libp2mr_signer.so, in the SDK image
#   make TARGET=host     build/pi-host/libp2mr_signer.so: the same signer without the GPU
#                        and the assembly, for checking slh_fast.c on a desktop
#
# Nothing here changes the desktop or ESP32-P4 builds.
TARGET ?= pi0w
ROOT := ../..
MBEDTLS := $(ROOT)/build/deps/mbedtls
include ../sources.mk

ifeq ($(TARGET),pi0w)
CC := /output/host/bin/arm-Buildroot-linux-gnueabihf-gcc
BUILD := $(ROOT)/build/pi0w
PI_DEFS := -DXCHAIN_ARM -DXSLH_BLOCKS_ASM -DP2MR_PI_GPU
PI_SRCS := slh_fast.c xs_sha256.c xs_chain_spec.c xs_gpu.c
ASM_OBJS := $(BUILD)/obj/xs_chain_arm.o $(BUILD)/obj/sha256-armv4.o $(BUILD)/obj/sha256-armv4-be.o
LDLIBS := -lpthread
else ifeq ($(TARGET),host)
CC ?= gcc
BUILD := $(ROOT)/build/pi-host
PI_DEFS := -DXCHAIN_C
PI_SRCS := slh_fast.c xs_sha256.c xs_chain_spec.c
ASM_OBJS :=
LDLIBS :=
else
$(error unknown TARGET $(TARGET) (pi0w or host))
endif
GEN := $(BUILD)/gen

CFLAGS := -O3 -flto -fPIC -std=gnu17 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function -fvisibility=default \
	-I. -I.. -I../desktop -I$(MBEDTLS)/include -I$(GEN) \
	-DMBEDTLS_CONFIG_FILE='"p2mr_mbedtls_config.h"' $(PI_DEFS)

SRCS := $(addprefix ../,$(P2MR_SRCS) desktop/rng.c) $(PI_SRCS) \
	$(addprefix $(MBEDTLS)/library/,$(MBEDTLS_SRCS))
OBJS := $(addprefix $(BUILD)/obj/,$(notdir $(SRCS:.c=.o)))
VPATH := $(sort $(dir $(SRCS)))
HDRS := ../p2mr_signer.h ../p521_field.h ../p521_g_table.inc ../desktop/p2mr_mbedtls_config.h \
	x_slh_impl.h x_gpu_mbox.h sha256_block.h

$(BUILD)/libp2mr_signer.so: $(OBJS) $(ASM_OBJS)
	$(CC) -shared $(CFLAGS) $(P2MR_LDFLAGS) -o $@ $^ $(LDLIBS)

# slh_fast.c's slh_sign() and slh_keygen_internal() stand in for slhdsa-c's, which keep
# the other parameter sets
$(BUILD)/obj/slh_dsa.o: CFLAGS += -Dslh_sign=slh_sign_jade \
	-Dslh_keygen_internal=slh_keygen_internal_jade
ifeq ($(TARGET),pi0w)
# slhdsa-c's compression (key generation, verification, the message hashes) is OpenSSL's
# ARM code; this define only renames the C one there to sha2_256_compress_soft
$(BUILD)/obj/sha2_256.o: CFLAGS += -DP2MR_HARDWARE_SHA256
endif

$(BUILD)/obj/%.o: %.c Makefile ../sources.mk $(HDRS) $(GEN)/x_gpu_sha_code.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c -o $@ $<

# The QPU kernels (gen_sha.py simulates them before it writes them out), the chain step,
# and slhdsa-c's variant of OpenSSL's block function, generated at build time
$(GEN)/x_gpu_sha_code.h: gen_sha.py qpu_asm.py
	@mkdir -p $(@D)
	python3 -B gen_sha.py $(GEN) > /dev/null

$(GEN)/xs_chain_arm.S: gen_chain_arm.py
	@mkdir -p $(@D)
	python3 -B gen_chain_arm.py > $@ 2> /dev/null

$(GEN)/sha256-armv4-be.S: openssl/make_be_variant.py openssl/sha256-armv4.S
	@mkdir -p $(@D)
	python3 -B openssl/make_be_variant.py openssl/sha256-armv4.S $@

$(BUILD)/obj/xs_chain_arm.o: $(GEN)/xs_chain_arm.S
	@mkdir -p $(@D)
	$(CC) -Wa,--noexecstack -c -o $@ $<

# OpenSSL's ARMv7 message loads (a word load and rev, both ARMv6 instructions), renamed
# so they cannot clash with a libcrypto in the same process
$(BUILD)/obj/sha256-armv4.o: openssl/sha256-armv4.S openssl/arm_arch.h
	@mkdir -p $(@D)
	$(CC) -Wa,--noexecstack -Iopenssl -D__ARM_ARCH__=7 \
		-Dsha256_block_data_order=pqb_sha256_blocks -c -o $@ $<

$(BUILD)/obj/sha256-armv4-be.o: $(GEN)/sha256-armv4-be.S openssl/arm_arch.h
	@mkdir -p $(@D)
	$(CC) -Wa,--noexecstack -Iopenssl -D__ARM_ARCH__=7 \
		-Dsha256_block_data_order=sha2_256_compress -c -o $@ $<

clean:
	rm -rf $(BUILD)

.PHONY: clean
