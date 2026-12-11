# CMake build for wolfFDO
#
# Copyright (C) 2026 wolfSSL Inc.
#
# Builds libwolffdo and libwolffdo_port_posix from the lists in sources.mk,
# with wolfSSL and wolfCOSE from the submodules under lib/ and
# config/user_settings.h (the default), or against an installed wolfSSL
# named with WOLFFDO_WOLFSSL_PREFIX. The WOLFFDO_* options map onto the
# compile-time switches of include/wolffdo/settings.h.
#
#   cmake -B build-cmake -DWOLFFDO_BUILD_EXAMPLES=ON
#   cmake --build build-cmake && ctest --test-dir build-cmake
#   cmake --install build-cmake --prefix /opt/wolffdo
#
# From another project: add_subdirectory(wolfFDO) and link wolffdo (and
# wolffdo_port_posix), or find_package(wolffdo) against an install.

cmake_minimum_required(VERSION 3.16)
project(wolffdo C)
include(GNUInstallDirs)

file(STRINGS include/wolffdo/version.h WOLFFDO_VERSION_LINE
     REGEX "LIBWOLFFDO_VERSION_STRING")
string(REGEX REPLACE ".*\"([^\"]*)\".*" "\\1" WOLFFDO_VERSION
       "${WOLFFDO_VERSION_LINE}")

set(WOLFFDO_WOLFSSL_PREFIX "" CACHE PATH
    "An installed wolfSSL (with options.h) instead of the submodule")
option(WOLFFDO_BUILD_TESTS "Build the unit tests" ON)
option(WOLFFDO_BUILD_EXAMPLES "Build the host examples" OFF)
option(WOLFFDO_NO_PQC "Leave the post-quantum suites out" OFF)
option(WOLFFDO_NO_MLKEM "Leave ML-KEM key exchange out" OFF)
option(WOLFFDO_NO_MLDSA "Leave HashML-DSA attestation out" OFF)
option(WOLFFDO_NO_PROTO_11 "FDO 2.0 only" OFF)
option(WOLFFDO_NO_DELEGATE "No delegate chains" OFF)
option(WOLFFDO_NO_DOWNLOAD "No fdo.download module" OFF)
option(WOLFFDO_NO_UPLOAD "No fdo.upload module" OFF)
option(WOLFFDO_NO_WGET "No fdo.wget module" OFF)
option(WOLFFDO_NO_COMMAND "No fdo.command module" OFF)
option(WOLFFDO_HAVE_BMO "The fdo.bmo module" OFF)
option(WOLFFDO_KEX20_DEVICE_RAND_FIRST "FDO 2.0 ShSe with the Device random first" OFF)
option(WOLFFDO_NO_SHA384 "No SHA-384 (needs no fdo.download, drops fdo.upload and fdo.wget)" OFF)
option(WOLFFDO_NO_ERROR_REPORT "Send no ErrorMessage on a local failure" OFF)
option(WOLFFDO_NO_ERROR_STRINGS "No error text table" OFF)
option(WOLFFDO_ES384 "The P-384 attestation profile" OFF)
option(WOLFFDO_DEBUG "Debug log callback" OFF)

# one source list for every build: sources.mk, one file per line
function(wolffdo_sources VAR)
    file(STRINGS ${CMAKE_CURRENT_SOURCE_DIR}/sources.mk LINES
         REGEX "^${VAR} \\+= ")
    set(result "")
    foreach(line ${LINES})
        string(REGEX REPLACE "^${VAR} \\+= *" "" entry "${line}")
        list(APPEND result "${entry}")
    endforeach()
    set(${VAR} "${result}" PARENT_SCOPE)
endfunction()
wolffdo_sources(WOLFFDO_CORE_SRC)
wolffdo_sources(WOLFFDO_PORT_POSIX_SRC)
wolffdo_sources(WOLFFDO_WOLFSSL_SRC)
list(TRANSFORM WOLFFDO_CORE_SRC PREPEND src/)
list(TRANSFORM WOLFFDO_PORT_POSIX_SRC PREPEND src/port/)

set(WOLFCOSE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/lib/wolfCOSE)
set(WOLFSSL_SRC ${CMAKE_CURRENT_SOURCE_DIR}/lib/wolfssl)
set(WOLFCOSE_FLAGS WOLFCOSE_ENABLE_DEPRECATED_ALGS WOLFCOSE_ENABLE_ES384
    WOLFCOSE_ENABLE_EXT_SIGN WOLFCOSE_ENABLE_HMAC384 WOLFCOSE_ENABLE_AESCCM
    WOLFCOSE_ENABLE_MLDSA)
set(WOLFFDO_OPTIONS WOLFFDO_NO_PQC WOLFFDO_NO_MLKEM WOLFFDO_NO_MLDSA
    WOLFFDO_NO_PROTO_11 WOLFFDO_NO_DELEGATE WOLFFDO_NO_DOWNLOAD
    WOLFFDO_NO_UPLOAD WOLFFDO_NO_WGET WOLFFDO_NO_COMMAND WOLFFDO_NO_SHA384 WOLFFDO_NO_ERROR_REPORT
    WOLFFDO_NO_ERROR_STRINGS WOLFFDO_ES384 WOLFFDO_DEBUG WOLFFDO_HAVE_BMO
    WOLFFDO_KEX20_DEVICE_RAND_FIRST)
set(WOLFFDO_DEFS "")
foreach(opt ${WOLFFDO_OPTIONS})
    if(${opt})
        list(APPEND WOLFFDO_DEFS ${opt})
    endif()
endforeach()

# wolfSSL: the submodule compiled with the host profile, or an install
if(WOLFFDO_WOLFSSL_PREFIX)
    add_library(wolfssl SHARED IMPORTED)
    find_library(WOLFSSL_LIBRARY wolfssl PATHS ${WOLFFDO_WOLFSSL_PREFIX}/lib
                 NO_DEFAULT_PATH)
    set_target_properties(wolfssl PROPERTIES IMPORTED_LOCATION ${WOLFSSL_LIBRARY}
        INTERFACE_INCLUDE_DIRECTORIES ${WOLFFDO_WOLFSSL_PREFIX}/include)
    set(WOLFSSL_SETTINGS "")
else()
    list(TRANSFORM WOLFFDO_WOLFSSL_SRC PREPEND ${WOLFSSL_SRC}/)
    add_library(wolfssl STATIC ${WOLFFDO_WOLFSSL_SRC})
    # Apple clang adds -I/usr/local/include ahead of -isystem directories, so
    # clang takes the submodule with -I and treats wolfssl/ as system headers
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
        target_include_directories(wolfssl PUBLIC
            $<BUILD_INTERFACE:${WOLFSSL_SRC}>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
        target_compile_options(wolfssl PUBLIC
            $<BUILD_INTERFACE:--system-header-prefix=wolfssl/>)
    else()
        target_include_directories(wolfssl SYSTEM PUBLIC
            $<BUILD_INTERFACE:${WOLFSSL_SRC}>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    endif()
    target_include_directories(wolfssl PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/config>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/wolffdo/config>)
    target_compile_definitions(wolfssl PUBLIC WOLFSSL_USER_SETTINGS
                               HAVE_ANONYMOUS_INLINE_AGGREGATES=1)
    target_compile_options(wolfssl PRIVATE -O2 -Wall -Wno-unused-parameter)
    target_link_libraries(wolfssl PUBLIC m)
endif()

file(GLOB WOLFCOSE_SRCS ${WOLFCOSE_DIR}/src/*.c)
add_library(wolfcose STATIC ${WOLFCOSE_SRCS})
target_include_directories(wolfcose PUBLIC
    $<BUILD_INTERFACE:${WOLFCOSE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_definitions(wolfcose PUBLIC ${WOLFCOSE_FLAGS}
                           HAVE_ANONYMOUS_INLINE_AGGREGATES=1)
target_compile_options(wolfcose PRIVATE -O2 -Wall -Wno-unused-parameter)
target_link_libraries(wolfcose PUBLIC wolfssl)

set(WOLFFDO_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wundef
    -Wmissing-prototypes -Wdeclaration-after-statement -Wformat=2 -Wcast-align
    -Wvla -Werror=vla)

add_library(wolffdo STATIC ${WOLFFDO_CORE_SRC})
target_include_directories(wolffdo PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_compile_definitions(wolffdo PUBLIC ${WOLFFDO_DEFS})
target_compile_definitions(wolffdo PRIVATE BUILDING_WOLFFDO)
target_compile_options(wolffdo PRIVATE ${WOLFFDO_WARNINGS} -fvisibility=hidden
                       -ffunction-sections -fdata-sections)
target_link_libraries(wolffdo PUBLIC wolfcose)
set_target_properties(wolffdo PROPERTIES C_STANDARD 99 C_EXTENSIONS OFF)

add_library(wolffdo_port_posix STATIC ${WOLFFDO_PORT_POSIX_SRC})
target_compile_definitions(wolffdo_port_posix PRIVATE BUILDING_WOLFFDO)
target_compile_options(wolffdo_port_posix PRIVATE ${WOLFFDO_WARNINGS}
                       -fvisibility=hidden)
target_link_libraries(wolffdo_port_posix PUBLIC wolffdo)
set_target_properties(wolffdo_port_posix PROPERTIES C_STANDARD 99
                      C_EXTENSIONS OFF)

if(WOLFFDO_BUILD_TESTS)
    enable_testing()
    add_executable(wolffdo_test tests/test_main.c tests/test_cbor.c
        tests/test_types.c tests/test_crypto.c tests/test_cred.c
        tests/test_eat.c tests/test_kex.c tests/test_di.c tests/test_to1.c
        tests/test_to2.c tests/test_rv.c tests/test_rsa.c tests/test_flow.c
        tests/test_net_tls.c tests/test_port.c tests/test_bmo.c tests/mock_owner.c)
    target_compile_options(wolffdo_test PRIVATE ${WOLFFDO_WARNINGS})
    target_link_libraries(wolffdo_test PRIVATE wolffdo_port_posix)
    set_target_properties(wolffdo_test PROPERTIES C_STANDARD 99
                          C_EXTENSIONS OFF)
    add_test(NAME wolffdo_test COMMAND wolffdo_test
             WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endif()

if(WOLFFDO_BUILD_EXAMPLES)
    add_library(wolffdo_examples_common STATIC examples/common.c)
    target_link_libraries(wolffdo_examples_common PUBLIC wolffdo_port_posix)
    foreach(ex di to1 onboard)
        add_executable(${ex} examples/${ex}.c)
        target_compile_options(${ex} PRIVATE ${WOLFFDO_WARNINGS})
        target_link_libraries(${ex} PRIVATE wolffdo_examples_common)
        set_target_properties(${ex} PROPERTIES C_STANDARD 99 C_EXTENSIONS OFF)
    endforeach()
endif()

install(TARGETS wolffdo wolffdo_port_posix wolfcose EXPORT wolffdoTargets
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(DIRECTORY include/wolffdo DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(DIRECTORY ${WOLFCOSE_DIR}/include/wolfcose
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
if(NOT WOLFFDO_WOLFSSL_PREFIX)
    install(TARGETS wolfssl EXPORT wolffdoTargets
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES config/user_settings.h
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/wolffdo/config)
    install(DIRECTORY ${WOLFSSL_SRC}/wolfssl
            DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
            FILES_MATCHING PATTERN "*.h")
endif()
install(EXPORT wolffdoTargets NAMESPACE wolffdo::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/wolffdo
        FILE wolffdoConfig.cmake)
