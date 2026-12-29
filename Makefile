.DELETE_ON_ERROR:

TARGET_NAME = nmesh
BUILD_DIR = build
BLST_LIB = $(BUILD_DIR)/blst/libblst.a
RANLIB ?= ranlib


TARGET_M := $(shell $(CC) -dumpmachine)
ifneq ($(findstring aarch64,$(TARGET_M)),)
LIBAEGIS_SRCS = ext/libaegis/src/aegis256/aegis256.c \
		ext/libaegis/src/aegis256/aegis256_soft.c \
		ext/libaegis/src/aegis256/aegis256_neon_aes.c \
		ext/libaegis/src/common/common.c \
		ext/libaegis/src/common/cpu.c \
		ext/libaegis/src/common/softaes.c
ARCH_CFLAGS = -march=armv8-a+crypto -DNATIVE_LITTLE_ENDIAN
else
LIBAEGIS_SRCS =
ARCH_CFLAGS = -march=x86-64 -mtune=native -DMODERN_CHACHA20 -DNATIVE_LITTLE_ENDIAN \
		-DHAVE_CPUID -DHAVE_MMINTRIN_H -DHAVE_EMMINTRIN_H -DHAVE_PMMINTRIN_H \
		-DHAVE_TMMINTRIN_H -DHAVE_SMMINTRIN_H -DHAVE_AVXINTRIN_H -DHAVE_AVX2INTRIN_H \
		-DHAVE_WMMINTRIN_H -DHAVE_IMMINTRIN_H -DHAVE_TI_MODE -DHAVE_GETXBV \
		-DHAVE_PCLMUL_INTRIN -DHAVE_AVX_INTRIN -DHAVE_ADXINTRIN_H -DHAVE_RDRAND
endif

SRCS = $(wildcard src/*.c) ext/monocypher/src/monocypher.c $(LIBAEGIS_SRCS)

CFLAGS_BASE = -std=gnu11 -Wall -Wextra -pthread -Iext/uthash/src \
		-Iext/libaegis/src/include -Iext/libaegis/src/common -Iext/monocypher/src \
		-D_GNU_SOURCE $(ARCH_CFLAGS)

CFLAGS_APP = $(CFLAGS_BASE) -Isrc -Iext/blst/bindings
ifneq ($(filter musl-gcc,$(notdir $(CC))),)
CFLAGS_APP += -idirafter /usr/include/$(TARGET_M) -idirafter /usr/include
endif
CFLAGS_LIB = $(CFLAGS_BASE) -Iext/blst/bindings
CFLAGS_DEP = -MMD -MP

LDFLAGS_COMMON = -static -pthread

CFLAGS_RELEASE = -O3 -flto -ffunction-sections -fdata-sections \
		 -fomit-frame-pointer -fno-asynchronous-unwind-tables \
		 -fno-stack-protector -fno-ident -fmerge-all-constants
LDFLAGS_RELEASE = -flto -s -Wl,--gc-sections -Wl,--build-id=none \
		  -Wl,-z,norelro -Wl,--no-export-dynamic

CFLAGS_DEBUG = -g -O0 -DDEBUG
LDFLAGS_DEBUG =

OBJS_REL = $(patsubst %.c,$(BUILD_DIR)/release/%.o,$(SRCS))
OBJS_DBG = $(patsubst %.c,$(BUILD_DIR)/debug/%.o,$(SRCS))
DEPS_REL = $(OBJS_REL:.o=.d)
DEPS_DBG = $(OBJS_DBG:.o=.d)

all: release

release: $(BUILD_DIR)/release/$(TARGET_NAME)

debug: $(BUILD_DIR)/debug/$(TARGET_NAME)

$(BLST_LIB): ext/blst/build.sh ext/blst/src/server.c ext/blst/build/assembly.S
	@mkdir -p $(@D)
	cd $(@D) && $(abspath $<) CC="$(CC)" AR="$(AR)" RANLIB="$(RANLIB)"

$(BUILD_DIR)/release/$(TARGET_NAME): $(OBJS_REL) $(BLST_LIB)
	$(CC) $^ -o $@ $(LDFLAGS_COMMON) $(LDFLAGS_RELEASE)

$(BUILD_DIR)/debug/$(TARGET_NAME): $(OBJS_DBG) $(BLST_LIB)
	$(CC) $^ -o $@ $(LDFLAGS_COMMON) $(LDFLAGS_DEBUG)

$(BUILD_DIR)/release/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_APP) $(CFLAGS_DEP) $(CFLAGS_RELEASE) -c $< -o $@

$(BUILD_DIR)/debug/src/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_APP) $(CFLAGS_DEP) $(CFLAGS_DEBUG) -c $< -o $@

$(BUILD_DIR)/release/ext/%.o: ext/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_LIB) $(CFLAGS_DEP) $(CFLAGS_RELEASE) -c $< -o $@

$(BUILD_DIR)/debug/ext/%.o: ext/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS_LIB) $(CFLAGS_DEP) $(CFLAGS_DEBUG) -c $< -o $@

clean:
	rm -rf $(BUILD_DIR)

.PHONY: all clean debug release
-include $(DEPS_REL) $(DEPS_DBG)
