# One translation unit per .cpp, compile and link as separate rules so ccache
# can cache every compile when installed.
TARGET_OS := $(shell uname -s)
CCACHE    := $(shell command -v ccache 2>/dev/null)
RAW_CXX   := $(if $(filter default,$(origin CXX)),$(if $(shell command -v clang++ 2>/dev/null),clang++,g++),$(CXX))
CXX       := $(if $(CCACHE),$(CCACHE) ,)$(RAW_CXX)
STD       := -std=c++23
WARN      := -Wall -Wextra -Wpedantic -Wshadow -Wnull-dereference -Wnon-virtual-dtor -Woverloaded-virtual \
             -Wformat=2 -Werror=return-type
HARDEN    := -fstack-protector-strong
ifeq ($(TARGET_OS),Darwin)
HARDEN    += -D_LIBCPP_HARDENING_MODE=_LIBCPP_HARDENING_MODE_FAST
endif
OPT       ?= -O2 -DNDEBUG
COLD_OPT  ?= $(if $(findstring -O2,$(OPT)),-Os -DNDEBUG,$(OPT))
LTO       ?= 0
# ARCH="-arch x86_64" builds the Intel form (runs under Rosetta on an ARM Mac).
ARCH      ?=
# Optional DNS-over-TLS support (`make TLS=1`).
TLS             ?= 0
TLS_VERSION     ?= openssl-3.6
OPENSSL_PREFIX  ?=
BASE_CXXFLAGS := $(STD) $(WARN) $(HARDEN) $(ARCH) -Iinclude -MMD -MP -fno-rtti
ifeq ($(LTO),1)
BASE_CXXFLAGS += -flto
endif
CXXFLAGS      := $(BASE_CXXFLAGS) $(OPT)
COLD_CXXFLAGS := $(BASE_CXXFLAGS) $(COLD_OPT)
ifeq ($(TARGET_OS),Darwin)
LDFLAGS   ?= -Wl,-dead_strip -Wl,-x
else
CXXFLAGS      += -ffunction-sections -fdata-sections -pthread
COLD_CXXFLAGS += -ffunction-sections -fdata-sections -pthread
LDFLAGS       ?= -Wl,--gc-sections -s -pthread
endif
ifeq ($(LTO),1)
LDFLAGS   += -flto
endif
LDFLAGS   += $(ARCH)
LDLIBS    :=
ifeq ($(TLS),1)
CXXFLAGS      += -DBLOCKHEAD_TLS
COLD_CXXFLAGS += -DBLOCKHEAD_TLS
ifneq ($(OPENSSL_PREFIX),)
CXXFLAGS      += -I$(OPENSSL_PREFIX)/include
COLD_CXXFLAGS += -I$(OPENSSL_PREFIX)/include
LDFLAGS       += -L$(OPENSSL_PREFIX)/lib
LDLIBS        += -lssl -lcrypto
else ifneq ($(shell pkg-config --exists openssl 2>/dev/null && echo ok),)
CXXFLAGS      += $(shell pkg-config --cflags openssl)
COLD_CXXFLAGS += $(shell pkg-config --cflags openssl)
LDLIBS        += $(shell pkg-config --libs openssl)
else ifeq ($(TARGET_OS),Darwin)
CXXFLAGS      += -I/opt/homebrew/opt/openssl@3/include
COLD_CXXFLAGS += -I/opt/homebrew/opt/openssl@3/include
LDFLAGS       += -L/opt/homebrew/opt/openssl@3/lib
LDLIBS        += -lssl -lcrypto
else
LDLIBS        += -lssl -lcrypto
endif
endif
BUILD     ?= build

HOT_SRC  := src/regex.cpp src/rules.cpp src/wire.cpp src/cache.cpp src/responder.cpp src/server.cpp
COLD_SRC := src/log.cpp src/lists.cpp src/config.cpp src/dot.cpp src/vip.cpp
LIB_SRC  := $(HOT_SRC) $(COLD_SRC)
LIB_OBJ  := $(LIB_SRC:%.cpp=$(BUILD)/%.o)
COLD_OBJ := $(BUILD)/src/main.o $(COLD_SRC:%.cpp=$(BUILD)/%.o)

all: $(BUILD)/blockhead $(BUILD)/bench_filter

$(COLD_OBJ): $(BUILD)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(COLD_CXXFLAGS) -c $< -o $@

$(BUILD)/%.o: %.cpp
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(BUILD)/blockhead: $(BUILD)/src/main.o $(LIB_OBJ)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/cache_test: $(BUILD)/tests/cache_test.o $(LIB_OBJ)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/logview_test: $(BUILD)/tests/logview_test.o $(LIB_OBJ)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/features_test: $(BUILD)/tests/features_test.o $(LIB_OBJ)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/bench_filter: $(BUILD)/bench/bench_filter.o $(LIB_OBJ)
	$(CXX) $(LDFLAGS) $^ $(LDLIBS) -o $@

asan:
	$(MAKE) BUILD=build-asan OPT="-O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all" \
		LDFLAGS="-fsanitize=address,undefined$(if $(filter Darwin,$(TARGET_OS)),, -pthread)" \
		build-asan/blockhead build-asan/cache_test build-asan/logview_test build-asan/features_test

clean:
	rm -rf build build-asan build-plain build-x86 build-tls

.PHONY: all asan clean
-include $(shell find $(BUILD) build build-asan build-plain build-x86 build-tls -name '*.d' 2>/dev/null)

test: asan
	build-asan/cache_test
	build-asan/logview_test
	build-asan/features_test build-asan/blockhead
	$(MAKE) -s BUILD=build-plain OPT="-O2 -DNDEBUG -DBLOCKHEAD_NO_SIMD" build-plain/blockhead build-plain/features_test
	build-plain/features_test build-plain/blockhead
ifneq ($(AGH_PARITY_DIR),)
	tests/parity.sh
	BLOCKHEAD=build-plain/blockhead tests/parity.sh
ifeq ($(TARGET_OS),Darwin)
	$(MAKE) -s BUILD=build-x86 ARCH="-arch x86_64" build-x86/blockhead
	BLOCKHEAD=build-x86/blockhead tests/parity.sh
endif
endif
	python3 tests/server_test.py build-asan/blockhead

.PHONY: test
