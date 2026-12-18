# Proteus — Universal APE Agent Harness Makefile
# Run inside WSL / Linux / macOS with cosmocc fetched via `make fetch`.

COSMO_BIN   := third_party/cosmocc/bin
COSMOCC     := $(COSMO_BIN)/cosmocc
COSMOCXX    := $(COSMO_BIN)/cosmoc++
COSMOAR     := $(COSMO_BIN)/cosmoar

# Fast single-arch host compilers for `make dev` / `make test`
HOST_ARCH   := $(shell uname -m)
ifeq ($(HOST_ARCH),arm64)
DEV_ARCH    := aarch64
else ifeq ($(HOST_ARCH),aarch64)
DEV_ARCH    := aarch64
else
DEV_ARCH    := x86_64
endif
DEV_CC      := $(COSMO_BIN)/$(DEV_ARCH)-unknown-cosmo-cc
DEV_CXX     := $(COSMO_BIN)/$(DEV_ARCH)-unknown-cosmo-c++
DEV_AR      := $(COSMO_BIN)/$(DEV_ARCH)-unknown-cosmo-ar

BUILD_DIR   := build
DEV_DIR     := $(BUILD_DIR)/dev
REL_DIR     := $(BUILD_DIR)/release

INCLUDES    := \
	-Isrc \
	-Ithird_party/yyjson/src \
	-Ithird_party/miniz \
	-Ithird_party/sqlite \
	-Ithird_party/quickjs-ng \
	-Ithird_party/libgrapheme \
	-Ithird_party/mbedtls/include \
	-Ithird_party/mbedtls/library \
	-Ithird_party/mbedtls/3rdparty/everest/include \
	-Ithird_party/mbedtls/3rdparty/everest/include/everest \
	-Ithird_party/mbedtls/3rdparty/everest/include/everest/kremlib \
	-Ithird_party/mbedtls/3rdparty/p256-m/p256-m/include \
	-Ithird_party/mbedtls/3rdparty/p256-m/p256-m/include/p256-m \
	-Ithird_party/mbedtls/3rdparty/p256-m/p256-m_driver_interface

MBED_DEF    := -DMBEDTLS_USER_CONFIG_FILE='"net/proteus_mbedtls_user_config.h"'
SQLITE_DEF  := -DSQLITE_THREADSAFE=1 -DSQLITE_OMIT_LOAD_EXTENSION=1 \
               -DSQLITE_OMIT_DEPRECATED=1 -DSQLITE_OMIT_DECLTYPE=1 \
               -DSQLITE_OMIT_PROGRESS_CALLBACK=1 -DSQLITE_OMIT_SHARED_CACHE=1 \
               -DSQLITE_OMIT_TRACE=1 -DSQLITE_OMIT_UTF16=1 -DSQLITE_DQS=0
QJS_DEF     := -D_GNU_SOURCE -DQUICKJS_NG_BUILD
COMMON_WARN := -Wall -Wextra -Wno-unused-parameter
C_FLAGS     := -mcosmo -std=c11 -O2 $(MBED_DEF) $(SQLITE_DEF) $(QJS_DEF) $(INCLUDES)
CXX_FLAGS   := -mcosmo -std=c++20 -fno-exceptions -fno-rtti $(COMMON_WARN) $(MBED_DEF) $(SQLITE_DEF) $(QJS_DEF) $(INCLUDES)

DEV_CFLAGS   := $(C_FLAGS) -g -ffunction-sections -fdata-sections
DEV_CXXFLAGS := $(CXX_FLAGS) -O1 -g -ffunction-sections -fdata-sections -MMD -MP
DEV_LDFLAGS  := -Wl,--gc-sections

SIZE_FLAGS   := -Os -ffunction-sections -fdata-sections -fno-unwind-tables -fno-asynchronous-unwind-tables -fmerge-all-constants
REL_CFLAGS   := -mcosmo -std=c11 $(SIZE_FLAGS) $(MBED_DEF) $(SQLITE_DEF) $(QJS_DEF) $(INCLUDES)
REL_CXXFLAGS := $(CXX_FLAGS) $(SIZE_FLAGS) -MMD -MP
REL_LDFLAGS  := -s -Wl,--gc-sections

# Third-party C sources
YYJSON_SRC  := third_party/yyjson/src/yyjson.c
MINIZ_SRC   := third_party/miniz/miniz.c
SQLITE_SRC  := third_party/sqlite/sqlite3.c
QJS_SRC     := \
	third_party/quickjs-ng/dtoa.c \
	third_party/quickjs-ng/libregexp.c \
	third_party/quickjs-ng/libunicode.c \
	third_party/quickjs-ng/quickjs.c
GRAPHEME_SRC := \
	third_party/libgrapheme/src/character.c \
	third_party/libgrapheme/src/utf8.c \
	third_party/libgrapheme/src/util.c
MBEDTLS_SRC := $(wildcard third_party/mbedtls/library/*.c) \
	third_party/mbedtls/3rdparty/everest/library/everest.c \
	third_party/mbedtls/3rdparty/everest/library/x25519.c \
	third_party/mbedtls/3rdparty/everest/library/Hacl_Curve25519_joined.c \
	third_party/mbedtls/3rdparty/p256-m/p256-m_driver_entrypoints.c \
	third_party/mbedtls/3rdparty/p256-m/p256-m/p256-m.c

TP_C_SRCS   := $(YYJSON_SRC) $(MINIZ_SRC) $(SQLITE_SRC) $(QJS_SRC) $(GRAPHEME_SRC) $(MBEDTLS_SRC)

# Proteus C++ sources (library vs entrypoints)
LIB_SRCS    := \
	src/overlay/overlay.cpp \
	src/net/http_client.cpp \
	src/store/store.cpp \
	src/security/permissions.cpp \
	src/tools/feedback.cpp \
	src/tools/tools.cpp \
	src/mcp/oauth.cpp \
	src/mcp/mcp_client.cpp \
	src/js/ts_stripper.cpp \
	src/hooks/hooks.cpp \
	src/js/code_mode.cpp \
	src/pack/pack.cpp \
	src/llm/provider_auth.cpp \
	src/llm/provider.cpp \
	src/core/agent_loop.cpp \
	src/tui/terminal.cpp \
	src/tui/markdown.cpp \
	src/tui/tui_app.cpp

MAIN_SRC    := src/main.cpp
TEST_SRC    := tests/test_main.cpp

# Object file lists
DEV_TP_OBJS   := $(patsubst %.c,$(DEV_DIR)/obj/%.o,$(TP_C_SRCS))
DEV_LIB_OBJS  := $(patsubst %.cpp,$(DEV_DIR)/obj/%.o,$(LIB_SRCS))
DEV_MAIN_OBJ  := $(DEV_DIR)/obj/$(MAIN_SRC:.cpp=.o)
DEV_TEST_OBJ  := $(DEV_DIR)/obj/$(TEST_SRC:.cpp=.o)

REL_TP_OBJS   := $(patsubst %.c,$(REL_DIR)/obj/%.o,$(TP_C_SRCS))
REL_LIB_OBJS  := $(patsubst %.cpp,$(REL_DIR)/obj/%.o,$(LIB_SRCS))
REL_MAIN_OBJ  := $(REL_DIR)/obj/$(MAIN_SRC:.cpp=.o)

# Zip packer (prefer cosmocc's bundled zip if present, else system zip)
ZIP_TOOL := $(shell if [ -x "$(COSMO_BIN)/zip" ]; then echo "$(CURDIR)/$(COSMO_BIN)/zip"; elif command -v zip >/dev/null 2>&1; then command -v zip; else echo ""; fi)

.PHONY: all fetch dev release release-host install bench test compile-commands clean pack-assets

all: dev

fetch:
	bash scripts/fetch_deps.sh

# --- Dev (fast single-arch x86_64 APE) ---
dev: $(BUILD_DIR)/proteus-dev.com

$(DEV_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(DEV_CC) $(DEV_CFLAGS) -c $< -o $@

$(DEV_DIR)/obj/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(DEV_CXX) $(DEV_CXXFLAGS) -c $< -o $@

$(DEV_DIR)/libdeps.a: $(DEV_TP_OBJS)
	@mkdir -p $(dir $@)
	$(DEV_AR) rcs $@ $^

$(BUILD_DIR)/proteus-dev.com: $(DEV_MAIN_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a
	@mkdir -p $(dir $@)
ifeq ($(DEV_ARCH),aarch64)
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_MAIN_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $(DEV_DIR)/proteus-dev.aarch64.elf
	$(COSMO_BIN)/apelink -l $(COSMO_BIN)/ape-aarch64.elf -M $(COSMO_BIN)/ape-m1.c -o $@ $(DEV_DIR)/proteus-dev.aarch64.elf
else
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_MAIN_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $@
endif
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@
	@echo "==> Built dev APE: $@"

# --- Release (fat x86_64 + aarch64 APE) ---
release: $(BUILD_DIR)/proteus.com

$(REL_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(COSMOCC) $(REL_CFLAGS) -c $< -o $@

$(REL_DIR)/obj/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(COSMOCXX) $(REL_CXXFLAGS) -c $< -o $@

$(REL_DIR)/libdeps.a: $(REL_TP_OBJS)
	@mkdir -p $(dir $@)
	$(COSMOAR) rcs $@ $^

$(BUILD_DIR)/proteus.com: $(REL_MAIN_OBJ) $(REL_LIB_OBJS) $(REL_DIR)/libdeps.a
	@mkdir -p $(dir $@)
	$(COSMOCXX) $(REL_CXXFLAGS) $(REL_LDFLAGS) $(REL_MAIN_OBJ) $(REL_LIB_OBJS) $(REL_DIR)/libdeps.a -o $@
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@
	@echo "==> Built fat release APE: $@"

# --- Compact single-arch host release APE (smallest & fastest on local host) ---
HOST_REL_DIR := $(BUILD_DIR)/release-$(DEV_ARCH)
HOST_TP_OBJS := $(patsubst %.c,$(HOST_REL_DIR)/obj/%.o,$(TP_C_SRCS))
HOST_LIB_OBJS := $(patsubst %.cpp,$(HOST_REL_DIR)/obj/%.o,$(LIB_SRCS))
HOST_MAIN_OBJ := $(HOST_REL_DIR)/obj/$(MAIN_SRC:.cpp=.o)

release-host: $(BUILD_DIR)/proteus-host.com

$(HOST_REL_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(DEV_CC) $(REL_CFLAGS) -c $< -o $@

$(HOST_REL_DIR)/obj/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(DEV_CXX) $(REL_CXXFLAGS) -c $< -o $@

$(HOST_REL_DIR)/libdeps.a: $(HOST_TP_OBJS)
	@mkdir -p $(dir $@)
	$(DEV_AR) rcs $@ $^

$(BUILD_DIR)/proteus-host.com: $(HOST_MAIN_OBJ) $(HOST_LIB_OBJS) $(HOST_REL_DIR)/libdeps.a
	@mkdir -p $(dir $@)
ifeq ($(DEV_ARCH),aarch64)
	$(DEV_CXX) $(REL_CXXFLAGS) $(DEV_LDFLAGS) $(HOST_MAIN_OBJ) $(HOST_LIB_OBJS) $(HOST_REL_DIR)/libdeps.a -o $(HOST_REL_DIR)/proteus-host.aarch64.elf
	$(COSMO_BIN)/apelink -l $(COSMO_BIN)/ape-aarch64.elf -M $(COSMO_BIN)/ape-m1.c -o $@ $(HOST_REL_DIR)/proteus-host.aarch64.elf
else
	$(DEV_CXX) $(REL_CXXFLAGS) $(REL_LDFLAGS) $(HOST_MAIN_OBJ) $(HOST_LIB_OBJS) $(HOST_REL_DIR)/libdeps.a -o $@
endif
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@
	@echo "==> Built compact $(DEV_ARCH) release APE: $@"

-include $(DEV_LIB_OBJS:.o=.d) $(DEV_MAIN_OBJ:.o=.d) $(DEV_TEST_OBJ:.o=.d) $(REL_LIB_OBJS:.o=.d) $(REL_MAIN_OBJ:.o=.d) $(HOST_LIB_OBJS:.o=.d) $(HOST_MAIN_OBJ:.o=.d)

# --- Pack runtime assets/ into the APE /zip/ filesystem (exclude repo-only brand/ & oauth-client.json) ---
pack-assets:
	@if [ -n "$(ZIP_TOOL)" ]; then \
		(cd assets && "$(ZIP_TOOL)" -qr "$(TARGET_BIN)" . -x 'brand/*' 'oauth-client.json'); \
	else \
		python3 scripts/pack_zip.py "$(TARGET_BIN)" assets; \
	fi

# On WSL2 without APE binfmt_misc, run Linux APE tests through ape-x86_64.elf directly.
APE_RUN := $(shell if [ -f /proc/sys/fs/binfmt_misc/WSLInterop ] && [ ! -f /proc/sys/fs/binfmt_misc/APE ]; then echo "$(COSMO_BIN)/ape-x86_64.elf"; fi)

# --- Tests ---
$(BUILD_DIR)/proteus-tests.com: $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a
	@mkdir -p $(dir $@)
ifeq ($(DEV_ARCH),aarch64)
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $(DEV_DIR)/proteus-tests.aarch64.elf
	$(COSMO_BIN)/apelink -l $(COSMO_BIN)/ape-aarch64.elf -M $(COSMO_BIN)/ape-m1.c -o $@ $(DEV_DIR)/proteus-tests.aarch64.elf
else
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $@
endif
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@

test: $(BUILD_DIR)/proteus-dev.com $(BUILD_DIR)/proteus-tests.com
	$(APE_RUN) ./$(BUILD_DIR)/proteus-tests.com

install: $(BUILD_DIR)/proteus.com
	sh scripts/install_local.sh $(CURDIR)/$(BUILD_DIR)/proteus.com

bench: $(BUILD_DIR)/proteus.com $(BUILD_DIR)/proteus-host.com
	python3 scripts/bench.py

# --- IDE support ---
compile-commands:
	python3 scripts/gen_compile_commands.py

clean:
	rm -rf $(BUILD_DIR)
