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

# Engine and app for other machines, in dist/. They need libraries at least as
# new as the ones here, so build on the oldest system they have to run on.
# Run "npm ci" in frontend/ first.
package:
	@$(MAKE) release NATIVE=OFF
	@cd frontend && npm run tauri build -- --bundles deb,rpm
	@mkdir -p dist
	@cp frontend/src-tauri/target/release/bundle/deb/*.deb \
		frontend/src-tauri/target/release/bundle/rpm/*.rpm dist/
	@tar -czf dist/ffig-linux-$$(uname -m).tar.gz LICENSE README.md SECURITY.md \
		-C $(CURDIR)/build ffig -C $(CURDIR)/frontend/src-tauri/target/release ffigui
	@ls -l dist

clean:
	@echo "Cleaning build directory..."
	@rm -rf $(BUILD_DIR)
