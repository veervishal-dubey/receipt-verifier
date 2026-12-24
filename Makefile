CXX ?= g++
CXXFLAGS ?= -std=c++17 -Wall -Wextra -O2

# Detect Homebrew libsodium on macOS or standard paths on Linux
HOMEBREW_PREFIX := $(shell [ -d /opt/homebrew/include ] && echo /opt/homebrew || echo /usr/local)
SODIUM_INC := $(shell pkg-config --cflags libsodium 2>/dev/null || echo -I$(HOMEBREW_PREFIX)/include)
SODIUM_LIB := $(shell pkg-config --libs libsodium 2>/dev/null || echo -L$(HOMEBREW_PREFIX)/lib -lsodium)

CORE_SRCS = src/receipt.cpp src/verify.cpp src/keys.cpp
EXT_SRCS = $(CORE_SRCS) src/decoder.cpp src/envelope.cpp

.PHONY: all clean test

all: build/receipt_demo build/receipt_cli build/test_encoding build/test_verify build/test_keys build/test_decoder

build:
	mkdir -p build

build/receipt_demo: src/main.cpp | build
	$(CXX) $(CXXFLAGS) $(SODIUM_INC) src/main.cpp -o $@ $(SODIUM_LIB)

build/receipt_cli: $(EXT_SRCS) src/cli.cpp | build
	$(CXX) $(CXXFLAGS) -Isrc $(SODIUM_INC) $(EXT_SRCS) src/cli.cpp -o $@ $(SODIUM_LIB)

build/test_encoding: src/receipt.cpp tests/testEncoding.cpp | build
	$(CXX) $(CXXFLAGS) -Isrc $(SODIUM_INC) src/receipt.cpp tests/testEncoding.cpp -o $@ $(SODIUM_LIB)

build/test_verify: src/receipt.cpp src/verify.cpp tests/testVerify.cpp | build
	$(CXX) $(CXXFLAGS) -Isrc $(SODIUM_INC) src/receipt.cpp src/verify.cpp tests/testVerify.cpp -o $@ $(SODIUM_LIB)

build/test_keys: $(CORE_SRCS) tests/testKeys.cpp | build
	$(CXX) $(CXXFLAGS) -Isrc $(SODIUM_INC) $(CORE_SRCS) tests/testKeys.cpp -o $@ $(SODIUM_LIB)

build/test_decoder: $(EXT_SRCS) tests/testDecoder.cpp | build
	$(CXX) $(CXXFLAGS) -Isrc $(SODIUM_INC) $(EXT_SRCS) tests/testDecoder.cpp -o $@ $(SODIUM_LIB)

test: build/test_encoding build/test_verify build/test_keys build/test_decoder
	./build/test_encoding
	./build/test_verify
	./build/test_keys
	./build/test_decoder

clean:
	rm -rf build
