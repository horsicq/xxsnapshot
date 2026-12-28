# Dependencies of xxsnapshot.
#
# xxsql brings SQLite and a focused xxfclib core (I/O, strings, progress).
# Reuse the public xxsql::xxfclib_core target, including parent-provided cores,
# to avoid duplicate sources and unrelated dependencies from the full
# xxfclib::xxfclib target. xxsnapshot adds only its own small SHA-256 slice.

set(XXSNAPSHOT_XXSQL_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../xxsql" CACHE PATH "xxsql source checkout")
set(XXSNAPSHOT_XXFCLIB_SOURCE_DIR "${CMAKE_CURRENT_LIST_DIR}/../../xxfclib" CACHE PATH "xxfclib source checkout")
get_filename_component(XXSNAPSHOT_XXSQL_SOURCE_DIR "${XXSNAPSHOT_XXSQL_SOURCE_DIR}" ABSOLUTE)
get_filename_component(XXSNAPSHOT_XXFCLIB_SOURCE_DIR "${XXSNAPSHOT_XXFCLIB_SOURCE_DIR}" ABSOLUTE)

if(NOT TARGET xxsql::xxsql)
    if(NOT EXISTS "${XXSNAPSHOT_XXSQL_SOURCE_DIR}/CMakeLists.txt")
        message(FATAL_ERROR "xxsql was not found at ${XXSNAPSHOT_XXSQL_SOURCE_DIR}; set XXSNAPSHOT_XXSQL_SOURCE_DIR")
    endif()
    function(xxsnapshot_add_xxsql)
        set(BUILD_SHARED_LIBS OFF)
        set(XXSQL_BUILD_CLI OFF)
        set(XXSQL_BUILD_TESTS OFF)
        set(XXSQL_XXFCLIB_SOURCE_DIR "${XXSNAPSHOT_XXFCLIB_SOURCE_DIR}")
        add_subdirectory("${XXSNAPSHOT_XXSQL_SOURCE_DIR}" "${CMAKE_BINARY_DIR}/_deps/xxsql" EXCLUDE_FROM_ALL)
    endfunction()
    xxsnapshot_add_xxsql()
endif()
if(NOT TARGET xxsql::xxfclib_core)
    message(FATAL_ERROR "xxsql did not define xxsql::xxfclib_core")
endif()

if(NOT TARGET xxsnapshot_xxfclib)
    set(_xxsnap_fc "${XXSNAPSHOT_XXFCLIB_SOURCE_DIR}")
    set(_xxsnap_fc_sources
        "${_xxsnap_fc}/src/algo/sha/xx_sha.c"
        "${_xxsnap_fc}/src/algo/sha/xx_sha_simd.c"
        "${_xxsnap_fc}/src/algo/sha/platforms/xx_sha_neon.c"
        "${_xxsnap_fc}/src/algo/sha/platforms/xx_sha_arm_crypto.c")
    foreach(_xxsnap_file IN LISTS _xxsnap_fc_sources)
        if(NOT EXISTS "${_xxsnap_file}")
            message(FATAL_ERROR "xxsnapshot needs ${_xxsnap_file}; set XXSNAPSHOT_XXFCLIB_SOURCE_DIR to a complete xxfclib checkout")
        endif()
    endforeach()
    # The extra slice must not repeat a source the accepted core already
    # compiles. Imported archives need not expose a SOURCES list.
    get_target_property(_xxsnap_core_sources xxsql::xxfclib_core SOURCES)
    if(_xxsnap_core_sources)
        foreach(_xxsnap_file IN LISTS _xxsnap_fc_sources)
            if(_xxsnap_file IN_LIST _xxsnap_core_sources)
                message(FATAL_ERROR "xxsnapshot_xxfclib repeats ${_xxsnap_file}, which xxsql's core already builds")
            endif()
        endforeach()
    endif()
    add_library(xxsnapshot_xxfclib STATIC ${_xxsnap_fc_sources})
    target_link_libraries(xxsnapshot_xxfclib PUBLIC xxsql::xxfclib_core)
    target_include_directories(xxsnapshot_xxfclib PRIVATE "${_xxsnap_fc}/include" "${_xxsnap_fc}/src")
    set_target_properties(xxsnapshot_xxfclib PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
        POSITION_INDEPENDENT_CODE ON)
    if(MSVC)
        target_compile_definitions(xxsnapshot_xxfclib PRIVATE _CRT_SECURE_NO_WARNINGS)
        target_compile_options(xxsnapshot_xxfclib PRIVATE /utf-8)
    elseif(UNIX)
        target_compile_definitions(xxsnapshot_xxfclib PRIVATE _POSIX_C_SOURCE=200809L)
    endif()
    unset(_xxsnap_fc)
    unset(_xxsnap_fc_sources)
    unset(_xxsnap_core_sources)
endif()
