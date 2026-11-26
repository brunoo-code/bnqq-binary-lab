cmake_minimum_required(VERSION 3.20)
project(bnqq_binary_lab VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(bnqq-pe-inspect src/main.cpp)
if (MSVC)
    target_compile_options(bnqq-pe-inspect PRIVATE /W4 /permissive-)
else()
    target_compile_options(bnqq-pe-inspect PRIVATE -Wall -Wextra -Wpedantic)
endif()

enable_testing()
add_test(NAME help COMMAND bnqq-pe-inspect --help)
