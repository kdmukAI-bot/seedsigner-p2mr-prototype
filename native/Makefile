# Desktop shared library for CPython. Run scripts/fetch_deps.sh first (it clones mbedTLS).
BUILD := ../build/desktop
MBEDTLS := ../build/deps/mbedtls
include sources.mk

CFLAGS += -O2 -g -fPIC -std=gnu17 -Wall -Wextra -Wno-unused-parameter -fvisibility=default \
	-I. -Idesktop -I$(MBEDTLS)/include -DMBEDTLS_CONFIG_FILE='"p2mr_mbedtls_config.h"' $(EXTRA)

SRCS := $(P2MR_SRCS) desktop/rng.c $(addprefix $(MBEDTLS)/library/,$(MBEDTLS_SRCS))
OBJS := $(addprefix $(BUILD)/obj/,$(notdir $(SRCS:.c=.o)))
VPATH := $(sort $(dir $(SRCS)))

$(BUILD)/libp2mr_signer.so: $(OBJS)
	$(CC) -shared $(EXTRA) -o $@ $^

$(BUILD)/obj/%.o: %.c Makefile sources.mk p2mr_signer.h desktop/p2mr_mbedtls_config.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -rf $(BUILD)

.PHONY: clean
