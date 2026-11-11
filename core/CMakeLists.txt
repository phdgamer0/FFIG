cmake_minimum_required(VERSION 3.16)
project(FFIG_Core C CXX)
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
add_executable(ffig_core ${SOURCES})
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  target_compile_options(ffig_core PRIVATE 
      -O3
      -march=native 
      -Wall 
      -Wextra
  )
endif()
if(lto_supported)
    set_target_properties(ffig_core PROPERTIES INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
target_link_libraries(ffig_core 
    PRIVATE 
    Boost::headers
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    PkgConfig::NGHTTP2
    mimalloc
    unordered_dense::unordered_dense
)
set_target_properties(ffig_core PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../build"
)
