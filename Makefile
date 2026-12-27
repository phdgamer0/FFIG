.PHONY: all release debug package clean

BUILD_DIR := core/build
SOURCE_DIR := core

# ON is for this machine only: the binary may not start on another CPU.
NATIVE ?= ON

all: release

release:
	@cmake -S $(SOURCE_DIR) -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Release \
		-DFFIG_NATIVE=$(NATIVE) \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	@cmake --build $(BUILD_DIR) --parallel 6

debug:
	@cmake -S $(SOURCE_DIR) -B $(BUILD_DIR) \
		-DCMAKE_BUILD_TYPE=Debug \
		-DCMAKE_EXPORT_COMPILE_COMMANDS=ON
	@cmake --build $(BUILD_DIR) --parallel 6

# Engine and app in one archive, dist/ffig-TARGET-x86_64.tar.gz, with an
# installer. TARGET is this distribution, see scripts/needs. Run "npm ci" in
# frontend/ first.
TARGET ?= $(shell . /etc/os-release && echo $$ID)
package:
	@$(MAKE) release NATIVE=OFF
	@cd frontend && npm run tauri build -- --no-bundle
	@scripts/package.sh $(TARGET)

clean:
	@echo "Cleaning build directory..."
	@rm -rf $(BUILD_DIR)
