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
	$(CC) -shared $(EXTRA) $(P2MR_LDFLAGS) -o $@ $^

$(BUILD)/obj/%.o: %.c Makefile sources.mk p2mr_signer.h p521_field.h p521_g_table.inc desktop/p2mr_mbedtls_config.h
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) -c -o $@ $<

# Compares p521_field.c's routines with mbedTLS's own (see desktop/field_check.c)
CHECK_OBJS := $(BUILD)/obj/field_check.o \
	$(addprefix $(BUILD)/obj/,$(MBEDTLS_SRCS:.c=.o))

$(BUILD)/obj/field_check.o: p521_field.c

$(BUILD)/field_check: $(CHECK_OBJS)
	$(CC) $(EXTRA) $(P2MR_LDFLAGS) -o $@ $^

field-check: $(BUILD)/field_check
	$(BUILD)/field_check $(ROUNDS)

clean:
	rm -rf $(BUILD)

.PHONY: clean field-check
