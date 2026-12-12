# MicroPython's desktop ("unix") build with the native modules that the prototype uses on
# the ESP32: p2mr_signer, plus the firmware's own secp256k1 and hashlib bindings, compiled
# from the builder's source (copied to build/deps/builder by scripts/fetch_deps.sh).
P2MR_NATIVE := $(USERMOD_DIR)/../..
P2MR_DEPS := $(P2MR_NATIVE)/../build/deps
include $(P2MR_NATIVE)/sources.mk

SRC_USERMOD_C += $(P2MR_NATIVE)/mpy/modp2mr_signer.c \
	$(P2MR_DEPS)/builder/bindings/modhashlibext.c \
	$(P2MR_DEPS)/builder/deps/esp-secp256k1/mpy/modsecp256k1.c

SRC_USERMOD_LIB_C += $(addprefix $(P2MR_NATIVE)/,$(P2MR_SRCS) desktop/rng.c) \
	$(addprefix $(P2MR_DEPS)/mbedtls/library/,$(MBEDTLS_SRCS)) \
	$(P2MR_DEPS)/builder/deps/esp-hashlib-ext/hashlib_ext.c \
	$(P2MR_DEPS)/builder/deps/esp-secp256k1/secp256k1-zkp/src/secp256k1.c

P2MR_SECP := $(P2MR_DEPS)/builder/deps/esp-secp256k1
CFLAGS_USERMOD += -I$(P2MR_NATIVE) -I$(P2MR_NATIVE)/desktop -I$(P2MR_NATIVE)/desktop/shims \
	-I$(P2MR_DEPS)/mbedtls/include -DMBEDTLS_CONFIG_FILE='"p2mr_mbedtls_config.h"' \
	-I$(P2MR_DEPS)/builder/deps/esp-hashlib-ext \
	-I$(P2MR_SECP)/config -I$(P2MR_SECP)/generated -I$(P2MR_SECP)/secp256k1-zkp \
	-I$(P2MR_SECP)/secp256k1-zkp/src -I$(P2MR_SECP)/secp256k1-zkp/include -DHAVE_CONFIG_H=1 \
	-Wno-unused-function -Wno-unused-parameter -Wno-error
LDFLAGS_USERMOD += $(P2MR_LDFLAGS)
