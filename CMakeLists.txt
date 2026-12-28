cmake_minimum_required(VERSION 3.21)
project(xxsnapshot VERSION 0.1.0 DESCRIPTION "System snapshot and difference library" LANGUAGES C)

include(GNUInstallDirs)

set(_xxsnapshot_top_level OFF)
if(CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
    set(_xxsnapshot_top_level ON)
endif()

option(XXSNAPSHOT_BUILD_TESTS "Build the xxsnapshot unit tests" ${_xxsnapshot_top_level})
option(XXSNAPSHOT_LIVE_TESTS "Also register live tests that create and remove files, registry keys, objects and processes" ON)

include(cmake/xxsnapshot_deps.cmake)

set(XXSNAPSHOT_SOURCES
    include/xxsnapshot/xxsnapshot.h
    src/xxsnap_internal.h
    src/xxsnap_util.c
    src/xxsnap_providers.c
    src/xxsnap_db.c
    src/xxsnap_capture.c
    src/xxsnap_snapshot.c
    src/xxsnap_compare.c
    src/xxsnap_diff.c
    src/xxsnap_output.c
    src/xxsnap_filter.c
    src/providers/files_win32.c
    src/providers/files_posix.c
    src/providers/registry_win32.c
    src/providers/objects_win32.c
    src/providers/processes_win32.c
    src/providers/processes_linux.c
    src/providers/processes_macos.c
    src/providers/services_win32.c
    src/providers/services_linux.c
    src/providers/services_macos.c
    src/providers/drivers_win32.c
    src/providers/drivers_linux.c
    src/providers/drivers_macos.c
    src/providers/other_posix.c
    src/providers/plist.c)
if(WIN32)
    list(APPEND XXSNAPSHOT_SOURCES src/xxsnap_platform_win32.c)
else()
    list(APPEND XXSNAPSHOT_SOURCES src/xxsnap_platform_posix.c)
endif()

# Always static: the API exposes no allocator-crossing objects, but the
# providers share internal state with the core.
add_library(xxsnapshot STATIC ${XXSNAPSHOT_SOURCES})
add_library(xxsnapshot::xxsnapshot ALIAS xxsnapshot)
target_include_directories(xxsnapshot
    PUBLIC "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_compile_definitions(xxsnapshot PUBLIC XXSNAP_STATIC PRIVATE XXSNAP_BUILDING_LIBRARY)
target_compile_features(xxsnapshot PUBLIC c_std_11)
set_target_properties(xxsnapshot PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
    POSITION_INDEPENDENT_CODE ON)
target_link_libraries(xxsnapshot PUBLIC xxsql::xxsql xxsnapshot_xxfclib xxsql::xxfclib_core)
if(WIN32)
    target_compile_definitions(xxsnapshot PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _CRT_SECURE_NO_WARNINGS UNICODE _UNICODE)
    target_link_libraries(xxsnapshot PUBLIC advapi32 ole32 oleaut32 shell32)
elseif(APPLE)
    target_compile_definitions(xxsnapshot PRIVATE _DARWIN_C_SOURCE)
    find_library(XXSNAPSHOT_IOKIT IOKit)
    find_library(XXSNAPSHOT_COREFOUNDATION CoreFoundation)
    if(XXSNAPSHOT_IOKIT AND XXSNAPSHOT_COREFOUNDATION)
        target_link_libraries(xxsnapshot PUBLIC "${XXSNAPSHOT_IOKIT}" "${XXSNAPSHOT_COREFOUNDATION}")
        target_compile_definitions(xxsnapshot PRIVATE XXSNAPSHOT_HAVE_IOKIT=1)
    endif()
else()
    target_compile_definitions(xxsnapshot PRIVATE _GNU_SOURCE _FILE_OFFSET_BITS=64)
endif()
if(MSVC)
    target_compile_options(xxsnapshot PRIVATE /W4 /utf-8)
else()
    target_compile_options(xxsnapshot PRIVATE -Wall -Wextra -Wpedantic)
endif()

if(XXSNAPSHOT_BUILD_TESTS)
    enable_testing()
    function(xxsnapshot_test name)
        add_executable(${name} ${ARGN})
        target_link_libraries(${name} PRIVATE xxsnapshot::xxsnapshot)
        target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}/tests")
        set_target_properties(${name} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
        if(MSVC)
            target_compile_options(${name} PRIVATE /W4 /utf-8)
            target_compile_definitions(${name} PRIVATE _CRT_SECURE_NO_WARNINGS WIN32_LEAN_AND_MEAN NOMINMAX)
        else()
            target_compile_options(${name} PRIVATE -Wall -Wextra)
        endif()
    endfunction()
    xxsnapshot_test(xxsnapshot_unit tests/test_unit.c)
    add_test(NAME xxsnapshot.unit COMMAND xxsnapshot_unit)
    set_tests_properties(xxsnapshot.unit PROPERTIES LABELS unit)
    xxsnapshot_test(xxsnapshot_schema_docs tests/schema_docs.c)
    add_test(NAME xxsnapshot.schema_docs COMMAND xxsnapshot_schema_docs "${CMAKE_CURRENT_SOURCE_DIR}/docs/SCHEMA.md")
    set_tests_properties(xxsnapshot.schema_docs PROPERTIES LABELS "unit;docs")
    xxsnapshot_test(xxsnapshot_posix_escapes tests/test_posix_escapes.c)
    add_test(NAME xxsnapshot.posix_escapes COMMAND xxsnapshot_posix_escapes)
    set_tests_properties(xxsnapshot.posix_escapes PROPERTIES LABELS unit)
    xxsnapshot_test(xxsnapshot_posix_globs tests/test_posix_globs.c)
    add_test(NAME xxsnapshot.posix_globs COMMAND xxsnapshot_posix_globs)
    set_tests_properties(xxsnapshot.posix_globs PROPERTIES LABELS unit TIMEOUT 60)
    xxsnapshot_test(xxsnapshot_glob_utf8 tests/test_glob_utf8.c)
    add_test(NAME xxsnapshot.glob_utf8 COMMAND xxsnapshot_glob_utf8)
    set_tests_properties(xxsnapshot.glob_utf8 PROPERTIES LABELS unit TIMEOUT 30)
    xxsnapshot_test(xxsnapshot_glob_casefold tests/test_glob_casefold.c)
    add_test(NAME xxsnapshot.glob_casefold COMMAND xxsnapshot_glob_casefold)
    set_tests_properties(xxsnapshot.glob_casefold PROPERTIES LABELS unit TIMEOUT 30)
    xxsnapshot_test(xxsnapshot_path_contains tests/test_path_contains.c)
    add_test(NAME xxsnapshot.path_contains COMMAND xxsnapshot_path_contains)
    set_tests_properties(xxsnapshot.path_contains PROPERTIES LABELS unit TIMEOUT 30)
    xxsnapshot_test(xxsnapshot_report_filter tests/test_report_filter.c)
    add_test(NAME xxsnapshot.report_filter COMMAND xxsnapshot_report_filter)
    set_tests_properties(xxsnapshot.report_filter PROPERTIES LABELS unit TIMEOUT 30)
    if(NOT CMAKE_CROSSCOMPILING)
        add_test(NAME xxsnapshot.cmake.core_targets COMMAND "${CMAKE_COMMAND}"
            "-DSNAPSHOT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DXXSQL_SOURCE_DIR=${XXSNAPSHOT_XXSQL_SOURCE_DIR}"
            "-DXXFCLIB_SOURCE_DIR=${XXSNAPSHOT_XXFCLIB_SOURCE_DIR}"
            "-DWORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/core-targets"
            "-DGENERATOR=${CMAKE_GENERATOR}"
            "-DC_COMPILER=${CMAKE_C_COMPILER}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/test_core_targets.cmake")
        set_tests_properties(xxsnapshot.cmake.core_targets PROPERTIES LABELS "cmake;integration" RUN_SERIAL TRUE TIMEOUT 180)
    endif()
    if(XXSNAPSHOT_LIVE_TESTS)
        if(NOT WIN32)
            add_test(NAME xxsnapshot.live.posix_escapes COMMAND xxsnapshot_posix_escapes --live)
            set_tests_properties(xxsnapshot.live.posix_escapes PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 60)
            add_test(NAME xxsnapshot.live.posix_globs COMMAND xxsnapshot_posix_globs --live)
            set_tests_properties(xxsnapshot.live.posix_globs PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 60)
            add_test(NAME xxsnapshot.live.glob_utf8 COMMAND xxsnapshot_glob_utf8 --live)
            set_tests_properties(xxsnapshot.live.glob_utf8 PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 30)
        endif()
        foreach(provider IN ITEMS files registry objects processes services drivers)
            # POSIX systems use live_<provider>_posix.c when the Windows test has a POSIX twin.
            set(_xxsnap_live_src tests/live_${provider}.c)
            if(NOT WIN32 AND EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/tests/live_${provider}_posix.c")
                set(_xxsnap_live_src tests/live_${provider}_posix.c)
            endif()
            xxsnapshot_test(xxsnapshot_live_${provider} ${_xxsnap_live_src})
            if(NOT WIN32)
                find_package(Threads REQUIRED)
                target_link_libraries(xxsnapshot_live_${provider} PRIVATE Threads::Threads)
            endif()
            add_test(NAME xxsnapshot.live.${provider} COMMAND xxsnapshot_live_${provider})
            set_tests_properties(xxsnapshot.live.${provider} PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 1800)
        endforeach()
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" OR APPLE)
            xxsnapshot_test(xxsnapshot_root_exclusions tests/root_exclusions_posix.c)
            add_test(NAME xxsnapshot.live.root_exclusions COMMAND xxsnapshot_root_exclusions)
            set_tests_properties(xxsnapshot.live.root_exclusions PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 60)
            xxsnapshot_test(xxsnapshot_root_normalization tests/root_normalization_posix.c)
            add_test(NAME xxsnapshot.live.root_normalization COMMAND xxsnapshot_root_normalization)
            set_tests_properties(xxsnapshot.live.root_normalization PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 60)
            xxsnapshot_test(xxsnapshot_own_output tests/own_output_posix.c)
            add_test(NAME xxsnapshot.live.own_output COMMAND xxsnapshot_own_output)
            set_tests_properties(xxsnapshot.live.own_output PROPERTIES LABELS live SKIP_RETURN_CODE 77 TIMEOUT 60)
        endif()
    endif()
endif()
