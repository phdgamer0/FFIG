.PHONY: all release debug clean

BUILD_DIR := core/build
SOURCE_DIR := core

all: release

release:
	@cmake -S $(SOURCE_DIR) -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Release \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	@cmake --build $(BUILD_DIR) --parallel 6

debug:
	@cmake -S $(SOURCE_DIR) -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Debug \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	@cmake --build $(BUILD_DIR) --parallel 6

clean:
	@echo "Cleaning build directory..."
	@rm -rf $(BUILD_DIR)
