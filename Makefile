.PHONY: all release debug clean

all: release

release:
	@mkdir -p build
	@cd build && cmake -DCMAKE_BUILD_TYPE=Release -DCMAKE_EXPORT_COMPILE_COMMANDS=ON ../backend && cmake --build . --parallel 6

debug:
	@mkdir -p build
	@cd build && cmake -DCMAKE_BUILD_TYPE=Debug ../backend && cmake --build . --parallel 6

clean:
	@echo "Cleaning build directory..."
	@rm -rf build
