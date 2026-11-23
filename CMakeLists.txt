cmake_minimum_required(VERSION 3.24)
project(StomaStrazh VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(MSVC)
    add_compile_options(/utf-8 /W4)
endif()

find_package(SQLite3 REQUIRED)
if(NOT TARGET SQLite3::SQLite3)
    add_library(SQLite3::SQLite3 ALIAS SQLite::SQLite3)
endif()
find_package(Threads REQUIRED)

add_library(stomastorazh_core
    src/core/Profiles.cpp
    src/core/Scanner.cpp
    src/detection/SignatureEngine.cpp
    src/security/HashService.cpp
)
target_include_directories(stomastorazh_core PUBLIC include)
target_link_libraries(stomastorazh_core PUBLIC SQLite3::SQLite3 Threads::Threads)
if(WIN32)
    target_compile_definitions(stomastorazh_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(stomastorazh_core PRIVATE bcrypt shell32 ole32 uuid)
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(stomastorazh_core PRIVATE OpenSSL::Crypto)
endif()

add_executable(stomastrazh src/main.cpp)
target_link_libraries(stomastrazh PRIVATE stomastorazh_core)
if(MINGW)
    target_link_options(stomastrazh PRIVATE -municode)
endif()

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
