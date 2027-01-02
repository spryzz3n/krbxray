cmake_minimum_required(VERSION 3.16)
project(krbxray VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

if(MSVC)
  add_compile_options(/W4 /utf-8)
else()
  add_compile_options(-Wall -Wextra -Wpedantic -Wshadow -Wconversion)
endif()

add_library(krbxray
  src/ccache.cpp
  src/crypto/hashes.cpp
  src/kirbi.cpp
  src/names.cpp
  src/ticket.cpp
)
target_include_directories(krbxray PUBLIC include)
