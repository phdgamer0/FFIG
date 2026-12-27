cmake_minimum_required(VERSION 3.16)
project(ffig C CXX)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
if(POLICY CMP0167)
    cmake_policy(SET CMP0167 NEW)
endif()
include(CheckIPOSupported)
check_ipo_supported(RESULT lto_supported OUTPUT error)
if(lto_supported)
    message(STATUS "Link-Time Optimization (LTO) is supported and enabled.")
endif()
find_package(Boost REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(NGHTTP2 REQUIRED IMPORTED_TARGET libnghttp2)
include_directories(include)

include(FetchContent)

# AddressSanitizer + UndefinedBehaviorSanitizer build, used by CI. mimalloc is
# left out of it because both want to replace malloc.
option(FFIG_SANITIZE "Build with ASan and UBSan" OFF)

if(NOT FFIG_SANITIZE)
# Fetch mimalloc
FetchContent_Declare(
    mimalloc
    GIT_REPOSITORY https://github.com/microsoft/mimalloc.git
    GIT_TAG        v2.1.2
)
set(MI_BUILD_SHARED ON CACHE BOOL "Build shared library" FORCE)
set(MI_BUILD_STATIC OFF CACHE BOOL "Build static library" FORCE)
set(MI_BUILD_TESTS OFF CACHE BOOL "Build tests" FORCE)
FetchContent_MakeAvailable(mimalloc)
endif()

# Fetch unordered_dense
FetchContent_Declare(
    unordered_dense
    GIT_REPOSITORY https://github.com/martinus/unordered_dense.git
    GIT_TAG        v4.4.0
)
FetchContent_MakeAvailable(unordered_dense)

set(SOURCES
    src/main.cpp
    src/fuzzer.cpp
    src/picohttpparser.c
)
add_executable(ffig ${SOURCES})
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  target_compile_options(ffig PRIVATE 
      -O3
      -march=native 
      -Wall 
      -Wextra
  )
endif()
if(lto_supported)
    set_target_properties(ffig PROPERTIES INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
target_link_libraries(ffig 
    PRIVATE 
    Boost::headers
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    PkgConfig::NGHTTP2
    unordered_dense::unordered_dense
)
if(FFIG_SANITIZE)
  target_compile_options(ffig PRIVATE -fsanitize=address,undefined
      -fno-sanitize-recover=all -fno-omit-frame-pointer -g)
  target_link_options(ffig PRIVATE -fsanitize=address,undefined)
else()
  target_link_libraries(ffig PRIVATE mimalloc)
endif()
set_target_properties(ffig PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../build"
)
