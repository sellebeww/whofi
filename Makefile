CMAKE ?= cmake
BUILD_DIR ?= build

.PHONY: all debug sanitizers test clean run-help run-interfaces

all:
	$(CMAKE) -S . -B "$(BUILD_DIR)" -DCMAKE_BUILD_TYPE=Release -DENABLE_ASAN=OFF -DENABLE_UBSAN=OFF
	+$(CMAKE) --build "$(BUILD_DIR)"

debug:
	$(CMAKE) -S . -B "$(BUILD_DIR)/debug" -DCMAKE_BUILD_TYPE=Debug
	+$(CMAKE) --build "$(BUILD_DIR)/debug"

sanitizers:
	$(CMAKE) -S . -B "$(BUILD_DIR)/sanitizers" -DCMAKE_BUILD_TYPE=Debug -DENABLE_ASAN=ON -DENABLE_UBSAN=ON
	+$(CMAKE) --build "$(BUILD_DIR)/sanitizers"

test: all
	$(CMAKE) -E chdir "$(BUILD_DIR)" ctest --output-on-failure

run-help: all
	"$(BUILD_DIR)/whofi" --help

run-interfaces: all
	"$(BUILD_DIR)/whofi" --interfaces

clean:
	rm -rf "$(BUILD_DIR)"
