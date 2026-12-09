cmake_minimum_required(VERSION 3.16)
project(aegis_net_engine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

add_compile_options(-Wall -Wextra -Wpedantic)

include_directories(${CMAKE_CURRENT_SOURCE_DIR}/cpp/include)

add_library(aegis_core STATIC
    cpp/src/flow_extractor.cpp
    cpp/src/packet_parser.cpp
)
set_target_properties(aegis_core PROPERTIES POSITION_INDEPENDENT_CODE ON)

# Optional pybind11 module
find_package(pybind11 QUIET)
if(pybind11_FOUND)
    pybind11_add_module(aegis_net_cpp python_bindings/bindings.cpp)
    target_link_libraries(aegis_net_cpp PRIVATE aegis_core)
endif()

# C++ Unit Test Executable
enable_testing()
add_executable(test_flow_extractor tests/test_flow_extractor.cpp)
target_link_libraries(test_flow_extractor PRIVATE aegis_core)
add_test(NAME FlowExtractorTests COMMAND test_flow_extractor)
