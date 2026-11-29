cmake_minimum_required(VERSION 3.16)
project(WinSpaceGuard VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(WinSpaceGuard src/main.cpp)

if(WIN32)
    target_link_libraries(WinSpaceGuard PRIVATE ws2_32)
    target_compile_definitions(WinSpaceGuard PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN NOMINMAX)
endif()
