cmake_minimum_required(VERSION 3.24)
project(StomaStrazh VERSION 1.0.1 LANGUAGES CXX)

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
    src/detection/Heuristics.cpp
    src/storage/Storage.cpp
    src/detection/SignatureEngine.cpp
    src/security/HashService.cpp
)
target_include_directories(stomastorazh_core PUBLIC include)
target_link_libraries(stomastorazh_core PUBLIC SQLite3::SQLite3 Threads::Threads)
if(WIN32)
    target_compile_definitions(stomastorazh_core PUBLIC NOMINMAX WIN32_LEAN_AND_MEAN)
    target_link_libraries(stomastorazh_core PRIVATE bcrypt crypt32 advapi32 shell32 ole32 uuid)
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(stomastorazh_core PRIVATE OpenSSL::Crypto)
endif()

add_executable(stomastrazh src/main.cpp)
target_link_libraries(stomastrazh PRIVATE stomastorazh_core)
if(MINGW)
    target_link_options(stomastrazh PRIVATE -municode)
endif()

if(WIN32)
    set_target_properties(stomastrazh PROPERTIES OUTPUT_NAME "stomastrazh-cli")
endif()

option(STOMA_GUI "Build the desktop application" ON)
if(STOMA_GUI)
    find_package(Qt6 REQUIRED COMPONENTS Core Gui Widgets)
    add_library(stoma_services src/background/Background.cpp src/detection/ClamEngine.cpp src/detection/LocalUpdate.cpp)
    target_link_libraries(stoma_services PUBLIC stomastorazh_core Qt6::Core PRIVATE ${CMAKE_DL_LIBS})
    add_library(stoma_traffic
        src/network/PacketAnalyzer.cpp
        src/network/FlowAnalyzer.cpp
        src/network/HeuristicAnalyzer.cpp
        src/network/PcapReader.cpp
    )
    target_include_directories(stoma_traffic PUBLIC src/network)
    add_library(stoma_ui STATIC
        src/ui/History.cpp src/ui/Protection.cpp src/ui/Scan.cpp src/ui/Schedules.cpp
        src/ui/Updates.cpp src/ui/Window.cpp src/network/TrafficReport.cpp
    )
    target_include_directories(stoma_ui PUBLIC src/ui)
    target_link_libraries(stoma_ui PUBLIC stoma_services stoma_traffic Qt6::Widgets)
    add_executable(stoma_desktop WIN32 src/ui/main.cpp)
    set_target_properties(stoma_desktop PROPERTIES OUTPUT_NAME StomaStrazh)
    target_link_libraries(stoma_desktop PRIVATE stoma_ui)
    target_compile_definitions(stoma_desktop PRIVATE STOMA_VERSION="${PROJECT_VERSION}")
    if(WIN32)
        enable_language(RC)
        target_sources(stoma_desktop PRIVATE resources/StomaStrazh.rc)
        target_include_directories(stoma_desktop PRIVATE resources)
    endif()
    add_custom_command(TARGET stoma_desktop POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/data" "$<TARGET_FILE_DIR:stoma_desktop>/data"
        VERBATIM)
endif()

include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()
