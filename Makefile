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

# With ccache installed, dev and test builds take what another folder has already compiled from its cache.
# `make CCACHE=` turns that off. Release builds don't use it: cosmocc writes a second object file, for
# aarch64, that ccache doesn't know about.
ifeq ($(origin CCACHE),undefined)
CCACHE      := $(shell command -v ccache 2>/dev/null)
endif
ifneq ($(CCACHE),)
DEV_CC      := $(CCACHE) $(DEV_CC)
DEV_CXX     := $(CCACHE) $(DEV_CXX)
# Debug information names the folder of the build. Without this, every folder would need its own objects.
DEV_MAP     := -fdebug-prefix-map=$(CURDIR)=.
export CCACHE_COMPILERTYPE := gcc
# The compiler is a script that hardly ever changes, so go by the checksum of the whole cosmocc archive.
COSMOCC_SUM := $(shell cat third_party/cosmocc/.sha256 2>/dev/null)
ifneq ($(COSMOCC_SUM),)
export CCACHE_COMPILERCHECK := string:$(COSMOCC_SUM)
endif
endif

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
SQLITE_DEF  := -DSQLITE_THREADSAFE=1 -DSQLITE_DQS=0 \
               -DSQLITE_DEFAULT_MEMSTATUS=0 -DSQLITE_LIKE_DOESNT_MATCH_BLOBS=1 \
               -DSQLITE_MAX_EXPR_DEPTH=0 -DSQLITE_UNTESTABLE=1 \
               -DSQLITE_DISABLE_PAGECACHE_OVERFLOW_STATS=1 \
               -DSQLITE_OMIT_LOAD_EXTENSION=1 -DSQLITE_OMIT_DEPRECATED=1 \
               -DSQLITE_OMIT_DECLTYPE=1 -DSQLITE_OMIT_PROGRESS_CALLBACK=1 \
               -DSQLITE_OMIT_SHARED_CACHE=1 -DSQLITE_OMIT_TRACE=1 \
               -DSQLITE_OMIT_UTF16=1 -DSQLITE_OMIT_AUTOVACUUM=1 \
               -DSQLITE_OMIT_AUTHORIZATION=1 -DSQLITE_OMIT_COMPLETE=1 \
               -DSQLITE_OMIT_DESERIALIZE=1 -DSQLITE_OMIT_EXPLAIN=1 \
               -DSQLITE_OMIT_GET_TABLE=1 -DSQLITE_OMIT_INCRBLOB=1 \
               -DSQLITE_OMIT_INTEGRITY_CHECK=1 -DSQLITE_OMIT_INTROSPECTION_PRAGMAS=1 \
               -DSQLITE_OMIT_JSON=1 -DHAVE_LOCALTIME_R=1 \
               -DSQLITE_OMIT_SCHEMA_PRAGMAS=1 -DSQLITE_OMIT_TCL_VARIABLE=1 \
               -DSQLITE_OMIT_TRUNCATE_OPTIMIZATION=1 \
               -DSQLITE_OMIT_XFER_OPT=1 -DSQLITE_OMIT_AUTOMATIC_INDEX=1 \
               -DSQLITE_OMIT_CASE_SENSITIVE_LIKE_PRAGMA=1 -DSQLITE_OMIT_COMPILEOPTION_DIAGS=1 \
               -DSQLITE_OMIT_HEX_INTEGER=1 -DSQLITE_OMIT_QUICKBALANCE=1 \
               -DSQLITE_OMIT_BUILTIN_TEST=1 -DSQLITE_OMIT_BETWEEN_OPTIMIZATION=1 \
               -DSQLITE_OMIT_OR_OPTIMIZATION=1 -DSQLITE_OMIT_LIKE_OPTIMIZATION=1 \
               -DSQLITE_OMIT_REINDEX=1 -DSQLITE_OMIT_ANALYZE=1 \
               -DSQLITE_OMIT_VIEW=1
YYJSON_DEF  := -DYYJSON_DISABLE_NON_STANDARD=1 -DYYJSON_DISABLE_UTILS=1 \
               -DYYJSON_DISABLE_INCR_READER=1 -DYYJSON_DISABLE_FILE=1 \
               -DYYJSON_DISABLE_FAST_FP_CONV=1
MINIZ_DEF   := -DMINIZ_NO_ARCHIVE_WRITING_APIS -DMINIZ_NO_ZLIB_APIS \
               -DMINIZ_NO_ZLIB_COMPATIBLE_NAMES -DMINIZ_NO_TIME
QJS_DEF     := -D_GNU_SOURCE -DQUICKJS_NG_BUILD -D__STDC_NO_ATOMICS__=1
TP_DEFS     := $(MBED_DEF) $(SQLITE_DEF) $(YYJSON_DEF) $(MINIZ_DEF) $(QJS_DEF)
COMMON_WARN := -Wall -Wextra -Wno-unused-parameter
C_FLAGS     := -mcosmo -std=c11 -O2 $(TP_DEFS) $(INCLUDES)
CXX_FLAGS   := -mcosmo -std=gnu++20 -fno-exceptions -fno-rtti $(COMMON_WARN) $(TP_DEFS) $(INCLUDES)

# The tests talk to a TLS server of their own, see tests/tls_server.hpp.
DEV_DEFS     := -DPROTEUS_WITH_TLS_SERVER
DEV_CFLAGS   := $(C_FLAGS) $(DEV_DEFS) -g $(DEV_MAP) -ffunction-sections -fdata-sections
DEV_CXXFLAGS := $(CXX_FLAGS) $(DEV_DEFS) -O1 -g $(DEV_MAP) -ffunction-sections -fdata-sections -MMD -MP
# --wrap: programs, pipes, files and exit codes on Windows, see src/core/win_process.cpp, and closing files, see
# src/core/zip_file_close.cpp (scripts/link_compact.py does the same)
WRAP_X86     := -Wl,--wrap=TerminateThisProcess -Wl,--wrap=ntspawn -Wl,--wrap=CreateNamedPipe \
                -Wl,--wrap=IsWindowsExecutable
WRAP_CLOSE   := -Wl,--wrap=__zipos_close -Wl,--wrap=__releasefd
DEV_LDFLAGS  := -Wl,--gc-sections $(WRAP_X86) $(WRAP_CLOSE)

SIZE_BASE    := -mtiny -DNDEBUG -Oz -fno-ident \
                -ffunction-sections -fdata-sections \
                -fno-unwind-tables -fno-asynchronous-unwind-tables \
                -fmerge-all-constants -fvisibility=hidden
CLANG_SIZE   := -mclang $(SIZE_BASE) -momit-leaf-frame-pointer -foptimize-sibling-calls \
                -mllvm -enable-machine-outliner -mllvm -machine-outliner-reruns=3
REL_CFLAGS   := -mcosmo -std=c11 $(CLANG_SIZE) $(TP_DEFS) $(INCLUDES)
REL_SQLITE_CFLAGS := -mcosmo -std=c11 $(SIZE_BASE) -fomit-frame-pointer $(TP_DEFS) $(INCLUDES)
REL_CXXFLAGS := $(CXX_FLAGS) $(CLANG_SIZE) -fvisibility-inlines-hidden -MMD -MP
REL_LDFLAGS  := -mtiny -s -Wl,--gc-sections -Wl,--sort-section=alignment

# Third-party C sources
YYJSON_SRC  := third_party/yyjson/src/yyjson.c
MINIZ_SRC   := third_party/miniz/miniz.c
SQLITE_SRC  := third_party/sqlite/sqlite3.c src/store/sqlite_stubs.c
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
	src/core/json_compact.cpp \
	src/core/json_file.cpp \
	src/core/run_settings.cpp \
	src/core/utf8.cpp \
	src/core/typos.cpp \
	src/core/text_regex.cpp \
	src/core/file_read.cpp \
	src/core/file_write.cpp \
	src/core/glob_pattern.cpp \
	src/core/git_files.cpp \
	src/core/win_files.cpp \
	src/core/file_walk.cpp \
	src/core/file_watch.cpp \
	src/overlay/overlay.cpp \
	src/net/http_client.cpp \
	src/net/proxy.cpp \
	src/store/store.cpp \
	src/store/session_locks.cpp \
	src/store/query_engine.cpp \
	src/security/path_policy.cpp \
	src/security/shell_command.cpp \
	src/security/shell_scan.cpp \
	src/security/delete_guard.cpp \
	src/security/approval_rules.cpp \
	src/security/file_rules.cpp \
	src/security/folder_reads.cpp \
	src/security/permissions.cpp \
	src/security/github_tokens.cpp \
	src/security/project_trust.cpp \
	src/tools/feedback.cpp \
	src/tools/text_format.cpp \
	src/tools/line_search.cpp \
	src/tools/search.cpp \
	src/tools/tools.cpp \
	src/mcp/oauth.cpp \
	src/mcp/mcp_content.cpp \
	src/mcp/mcp_client.cpp \
	src/mcp/mcp_server.cpp \
	src/js/js_memory.cpp \
	src/js/ts_stripper.cpp \
	src/js/script_engine.cpp \
	src/js/web_api.cpp \
	src/js/promoted_tools.cpp \
	src/hooks/claude_code.cpp \
	src/hooks/hooks.cpp \
	src/hooks/zero_ape.cpp \
	src/js/tool_search.cpp \
	src/js/code_mode.cpp \
	src/pack/pack.cpp \
	src/llm/model_facts.cpp \
	src/llm/retry.cpp \
	src/llm/provider_auth.cpp \
	src/llm/provider.cpp \
	src/llm/error_text.cpp \
	src/core/program.cpp \
	src/core/win_process.cpp \
	src/core/zip_file_close.cpp \
	src/core/sched_yield.cpp \
	src/core/thread_stack.cpp \
	src/core/bg_tracker.cpp \
	src/core/replay.cpp \
	src/core/agent_loop.cpp \
	src/core/sessions.cpp \
	src/core/provider_choice.cpp \
	src/core/key_help.cpp \
	src/core/command_words.cpp \
	src/core/saved_sessions.cpp \
	src/core/cli_args.cpp \
	src/core/piped_input.cpp \
	src/core/print_output.cpp \
	src/tui/terminal.cpp \
	src/tui/terminal_guard.cpp \
	src/tui/clipboard.cpp \
	src/tui/transcript.cpp \
	src/tui/attention.cpp \
	src/tui/markdown.cpp \
	src/tui/composer.cpp \
	src/tui/editor.cpp \
	src/tui/trust_prompt.cpp \
	src/tui/session_list.cpp \
	src/tui/key_help_view.cpp \
	src/tui/help_view.cpp \
	src/tui/tui_app.cpp

MAIN_SRC    := src/main.cpp
TEST_SRC    := $(sort $(wildcard tests/*.cpp))

# Object file lists
DEV_TP_OBJS   := $(patsubst %.c,$(DEV_DIR)/obj/%.o,$(TP_C_SRCS))
DEV_LIB_OBJS  := $(patsubst %.cpp,$(DEV_DIR)/obj/%.o,$(LIB_SRCS))
DEV_MAIN_OBJ  := $(DEV_DIR)/obj/$(MAIN_SRC:.cpp=.o)
DEV_TEST_OBJ  := $(patsubst %.cpp,$(DEV_DIR)/obj/%.o,$(TEST_SRC))

REL_TP_OBJS   := $(patsubst %.c,$(REL_DIR)/obj/%.o,$(TP_C_SRCS))
UNITY_SRCS    := $(filter-out src/core/json_compact.cpp,$(LIB_SRCS)) $(MAIN_SRC)
REL_UNITY_CPP := $(REL_DIR)/unity_release.cpp
REL_UNITY_OBJ := $(REL_DIR)/obj/unity_release.o
REL_JSON_OBJ  := $(REL_DIR)/obj/src/core/json_compact.o

# Zip packer (prefer cosmocc's bundled zip if present, else system zip)
ZIP_TOOL := $(shell if [ -x "$(COSMO_BIN)/zip" ]; then echo "$(CURDIR)/$(COSMO_BIN)/zip"; elif command -v zip >/dev/null 2>&1; then command -v zip; else echo ""; fi)

.PHONY: all fetch dev release release-host install bench test test-program test-tooling compile-commands clean pack-assets FORCE

# A program whose link has failed must not look finished to the next `make`.
.DELETE_ON_ERROR:

all: dev

fetch:
	bash scripts/fetch_deps.sh

# --- Dev (fast single-arch x86_64 APE) ---
dev: $(BUILD_DIR)/proteus-dev.com

$(DEV_DIR)/obj/third_party/yyjson/src/yyjson.o: third_party/yyjson/src/yyjson.c
	@mkdir -p $(dir $@)
	$(DEV_CC) $(DEV_CFLAGS) -include stdio.h -c $< -o $@

$(DEV_DIR)/obj/third_party/mbedtls/%.o: third_party/mbedtls/%.c src/net/proteus_mbedtls_user_config.h
	@mkdir -p $(dir $@)
	$(DEV_CC) $(DEV_CFLAGS) -c $< -o $@

# The options that SQLite is built with. When they change, it is compiled again.
$(DEV_DIR)/sqlite-options $(REL_DIR)/sqlite-options: FORCE
	@mkdir -p $(dir $@)
	@echo "$(SQLITE_DEF)" | cmp -s - $@ || echo "$(SQLITE_DEF)" > $@

$(DEV_DIR)/obj/third_party/sqlite/sqlite3.o $(DEV_DIR)/obj/src/store/sqlite_stubs.o: $(DEV_DIR)/sqlite-options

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

# SQLite uses switch(errno) which requires GCC's -fportcosmo; all other C/C++ uses Clang -Oz + outliner.
$(REL_DIR)/obj/third_party/sqlite/sqlite3.o: third_party/sqlite/sqlite3.c $(REL_DIR)/sqlite-options
	@mkdir -p $(dir $@)
	$(COSMOCC) $(REL_SQLITE_CFLAGS) -c $< -o $@

$(REL_DIR)/obj/third_party/yyjson/src/yyjson.o: third_party/yyjson/src/yyjson.c
	@mkdir -p $(dir $@)
	$(COSMOCC) $(REL_CFLAGS) -include stdio.h -c $< -o $@

$(REL_DIR)/obj/third_party/mbedtls/%.o: third_party/mbedtls/%.c src/net/proteus_mbedtls_user_config.h
	@mkdir -p $(dir $@)
	$(COSMOCC) $(REL_CFLAGS) -c $< -o $@

$(REL_DIR)/obj/src/store/sqlite_stubs.o: $(REL_DIR)/sqlite-options

$(REL_DIR)/obj/%.o: %.c
	@mkdir -p $(dir $@)
	$(COSMOCC) $(REL_CFLAGS) -c $< -o $@

$(REL_DIR)/obj/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(COSMOCXX) $(REL_CXXFLAGS) -c $< -o $@

$(REL_DIR)/libdeps.a: $(REL_TP_OBJS)
	@mkdir -p $(dir $@)
	$(COSMOAR) rcs $@ $^

$(REL_UNITY_CPP): $(UNITY_SRCS)
	@mkdir -p $(dir $@)
	@printf '#include "%s"\n' $(UNITY_SRCS) > $@

$(REL_UNITY_OBJ): $(REL_UNITY_CPP)
	@mkdir -p $(dir $@)
	$(COSMOCXX) $(REL_CXXFLAGS) -I. -c $< -o $@

$(BUILD_DIR)/proteus.com: $(REL_UNITY_OBJ) $(REL_JSON_OBJ) $(REL_DIR)/libdeps.a
	@mkdir -p $(dir $@)
	python3 scripts/link_compact.py --cosmo-bin $(COSMO_BIN) --mode fat --work-dir $(REL_DIR) -o $@ $(REL_UNITY_OBJ) $(REL_JSON_OBJ) $(REL_DIR)/libdeps.a
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@
	@echo "==> Built fat release APE: $@"

# --- Compact single-arch host release APE (reuses Clang -Oz unity release objects for local arch) ---
release-host: $(BUILD_DIR)/proteus-host.com

# The architecture. When it changes, the program is linked again.
$(REL_DIR)/host-arch: FORCE
	@mkdir -p $(dir $@)
	@echo "$(DEV_ARCH)" | cmp -s - $@ || echo "$(DEV_ARCH)" > $@

$(BUILD_DIR)/proteus-host.com: $(REL_UNITY_OBJ) $(REL_JSON_OBJ) $(REL_DIR)/libdeps.a $(REL_DIR)/host-arch
	@mkdir -p $(dir $@)
	python3 scripts/link_compact.py --cosmo-bin $(COSMO_BIN) --mode $(DEV_ARCH) --work-dir $(REL_DIR) -o $@ $(REL_UNITY_OBJ) $(REL_JSON_OBJ) $(REL_DIR)/libdeps.a
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@
	@echo "==> Built compact $(DEV_ARCH) release APE: $@"

-include $(DEV_LIB_OBJS:.o=.d) $(DEV_MAIN_OBJ:.o=.d) $(DEV_TEST_OBJ:.o=.d) \
         $(REL_UNITY_OBJ:.o=.d) $(REL_JSON_OBJ:.o=.d) $(REL_UNITY_OBJ:=.d) $(REL_JSON_OBJ:=.d)

# --- Pack runtime assets/ into the APE /zip/ filesystem (exclude repo-only brand/ & oauth-client.json) ---
pack-assets:
	python3 scripts/pack_zip.py "$(TARGET_BIN)" assets

# On WSL2 without APE binfmt_misc, run Linux APE tests through ape-x86_64.elf directly.
APE_RUN := $(shell if [ -f /proc/sys/fs/binfmt_misc/WSLInterop ] && [ ! -f /proc/sys/fs/binfmt_misc/APE ]; then echo "$(COSMO_BIN)/ape-x86_64.elf"; fi)

# --- Tests ---
# The list of test files. It also changes when a file is removed, so that the program is linked again.
$(DEV_DIR)/test-files: FORCE
	@mkdir -p $(dir $@)
	@echo "$(TEST_SRC)" | cmp -s - $@ || echo "$(TEST_SRC)" > $@

$(BUILD_DIR)/proteus-tests.com: $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a $(DEV_DIR)/test-files
	@mkdir -p $(dir $@)
ifeq ($(DEV_ARCH),aarch64)
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $(DEV_DIR)/proteus-tests.aarch64.elf
	$(COSMO_BIN)/apelink -l $(COSMO_BIN)/ape-aarch64.elf -M $(COSMO_BIN)/ape-m1.c -o $@ $(DEV_DIR)/proteus-tests.aarch64.elf
else
	$(DEV_CXX) $(DEV_CXXFLAGS) $(DEV_LDFLAGS) $(DEV_TEST_OBJ) $(DEV_LIB_OBJS) $(DEV_DIR)/libdeps.a -o $@
endif
	@$(MAKE) --no-print-directory pack-assets TARGET_BIN=$(CURDIR)/$@

# `make test TESTS="name other_name"` runs only those C++ tests.
test: test-program $(if $(TESTS),,test-tooling)

test-program: $(BUILD_DIR)/proteus-dev.com $(BUILD_DIR)/proteus-tests.com
	python3 tests/run_tests.py $(if $(APE_RUN),--loader $(APE_RUN)) $(BUILD_DIR)/proteus-tests.com $(TESTS)

# Runs next to the C++ tests, so it prints everything at once at the end. It waits for the build, because
# some of its tests have time limits.
test-tooling: $(BUILD_DIR)/proteus-dev.com $(BUILD_DIR)/proteus-tests.com
	@python3 tests/test_tooling.py > $(DEV_DIR)/test-tooling.log 2>&1; code=$$?; cat $(DEV_DIR)/test-tooling.log; exit $$code

install: $(BUILD_DIR)/proteus.com
	sh scripts/install_local.sh $(CURDIR)/$(BUILD_DIR)/proteus.com

bench: $(BUILD_DIR)/proteus.com $(BUILD_DIR)/proteus-host.com
	python3 scripts/bench.py

# --- IDE support ---
compile-commands:
	python3 scripts/gen_compile_commands.py

clean:
	rm -rf $(BUILD_DIR)

# Your own targets, if there are any. Git ignores this file.
-include local.mk
