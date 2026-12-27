cmake_minimum_required(VERSION 3.16)
project(ffig VERSION 1.0.0 LANGUAGES C CXX)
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

# Faster on this machine, but the binary may not start on another one.
option(FFIG_NATIVE "Optimise for the CPU of this machine" OFF)

# For distributions, whose builds have no network.
option(FFIG_SYSTEM_DEPS "Use installed mimalloc and unordered_dense" OFF)

if(FFIG_SYSTEM_DEPS)
  find_package(unordered_dense REQUIRED)
  if(NOT FFIG_SANITIZE)
    find_package(mimalloc REQUIRED)
  endif()
elseif(NOT FFIG_SANITIZE)
# Fetch mimalloc
FetchContent_Declare(
    mimalloc
    GIT_REPOSITORY https://github.com/microsoft/mimalloc.git
    GIT_TAG        v2.1.2
)
# Static, so that the binary can be copied without the build directory.
set(MI_BUILD_SHARED OFF CACHE BOOL "Build shared library" FORCE)
set(MI_BUILD_STATIC ON CACHE BOOL "Build static library" FORCE)
set(MI_BUILD_OBJECT OFF CACHE BOOL "Build object library" FORCE)
set(MI_BUILD_TESTS OFF CACHE BOOL "Build tests" FORCE)
FetchContent_MakeAvailable(mimalloc)
# Not installed along with ffig.
set_property(DIRECTORY ${mimalloc_SOURCE_DIR} PROPERTY EXCLUDE_FROM_ALL ON)
endif()

if(NOT FFIG_SYSTEM_DEPS)
# Fetch unordered_dense
FetchContent_Declare(
    unordered_dense
    GIT_REPOSITORY https://github.com/martinus/unordered_dense.git
    GIT_TAG        v4.4.0
)
FetchContent_MakeAvailable(unordered_dense)
set_property(DIRECTORY ${unordered_dense_SOURCE_DIR} PROPERTY
             EXCLUDE_FROM_ALL ON)
endif()

set(SOURCES
    src/main.cpp
    src/fuzzer.cpp
    src/login.cpp
    src/watch.cpp
    src/report.cpp
    src/update.cpp
    src/picohttpparser.c
)
add_executable(ffig ${SOURCES})
if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
  target_compile_options(ffig PRIVATE 
      -O3
      $<$<BOOL:${FFIG_NATIVE}>:-march=native>
      -Wall 
      -Wextra
  )
endif()
if(lto_supported)
    set_target_properties(ffig PROPERTIES INTERPROCEDURAL_OPTIMIZATION TRUE)
endif()
target_compile_definitions(ffig PRIVATE FFIG_VERSION="${PROJECT_VERSION}")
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
  if(FFIG_SYSTEM_DEPS)
    target_link_libraries(ffig PRIVATE mimalloc)
  else()
    target_link_libraries(ffig PRIVATE mimalloc-static)
  endif()
endif()
set_target_properties(ffig PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}/../build"
)

include(GNUInstallDirs)
install(TARGETS ffig DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES ../LICENSE ../README.md DESTINATION ${CMAKE_INSTALL_DOCDIR})
