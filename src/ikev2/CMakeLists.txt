# SPDX-License-Identifier: GPL-2.0-or-later
# ocgui-ikev2: the program that speaks IKEv2 for the network service. It needs
# what scripts/build-strongswan.sh has built; without that it is left out, and
# the application then knows only OpenConnect.
set(strongswan "${PROJECT_SOURCE_DIR}/build/deps/strongswan" CACHE PATH "What scripts/build-strongswan.sh has made")
if(NOT EXISTS "${strongswan}/stamp")
    message(STATUS "strongSwan has not been built: no IKEv2")
    return()
endif()

# The libraries and the plugins they were built with, as configure wrote them down.
file(STRINGS "${strongswan}/build/Makefile" plugins REGEX "^charon_plugins = ")
string(REGEX REPLACE "^charon_plugins = *" "" plugins "${plugins}")
file(STRINGS "${strongswan}/build/Makefile" more REGEX "^LIBS = ")
string(REGEX REPLACE "^LIBS = *" "" more "${more}")
separate_arguments(more)

set(ikev2_sources addresses.c crypto.c engine.c exchange.c gateway.c main.c names.c networks.c probe.c thinlog.c userland.c)
add_library(ikev2-strongswan INTERFACE)
target_compile_options(ikev2-strongswan INTERFACE "SHELL:-include \"${strongswan}/build/config.h\"" -Wall -Wextra
    -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wno-pointer-sign
    -Wno-pedantic $<$<C_COMPILER_ID:AppleClang,Clang>:-Wno-language-extension-token>) # strongSwan is written in GNU C
target_include_directories(ikev2-strongswan INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}")
target_include_directories(ikev2-strongswan SYSTEM INTERFACE "${strongswan}/build"
    "${strongswan}/source/src/libstrongswan" "${strongswan}/source/src/libcharon" "${strongswan}/source/src/libipsec")
target_compile_definitions(ikev2-strongswan INTERFACE "PLUGINS=\"${plugins}\"")
target_link_libraries(ikev2-strongswan INTERFACE
    "${strongswan}/build/src/libcharon/.libs/libcharon.a" "${strongswan}/build/src/libipsec/.libs/libipsec.a"
    "${strongswan}/build/src/libstrongswan/.libs/libstrongswan.a" ${more})
find_library(ikev2_crypto NAMES crypto REQUIRED)
target_link_libraries(ikev2-strongswan INTERFACE "${ikev2_crypto}")
find_path(ikev2_crypto_include openssl/provider.h REQUIRED)
target_include_directories(ikev2-strongswan SYSTEM INTERFACE "${ikev2_crypto_include}")

if(WIN32)
    # Wintun: the header and the library of the archive the client already ships.
    file(ARCHIVE_EXTRACT INPUT "${PROJECT_SOURCE_DIR}/wintun/wintun-0.14.1.zip" DESTINATION "${CMAKE_CURRENT_BINARY_DIR}")
    add_executable(ocgui-ikev2 ${ikev2_sources} platform_win.c)
    target_include_directories(ocgui-ikev2 SYSTEM PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/wintun/include")
    target_compile_definitions(ocgui-ikev2 PRIVATE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    # As strongSwan itself: its packets are structures without gaps.
    target_compile_options(ikev2-strongswan INTERFACE -mno-ms-bitfields)
    # After the static libraries, which need them: what an INTERFACE library
    # brings comes behind everything the program names itself.
    target_link_libraries(ikev2-strongswan INTERFACE ws2_32 iphlpapi psapi ole32 crypt32 bcrypt advapi32 pthread)
    target_link_libraries(ocgui-ikev2 PRIVATE ikev2-strongswan)
elseif(APPLE)
    add_executable(ocgui-ikev2 ${ikev2_sources} platform_mac.c)
    target_link_libraries(ocgui-ikev2 PRIVATE ikev2-strongswan "-framework SystemConfiguration" "-framework CoreFoundation")
endif()
if(TARGET ocgui-ikev2)
    set_target_properties(ocgui-ikev2 PROPERTIES C_STANDARD 11 C_EXTENSIONS ON RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")
endif()

# For the tests: the same engine without a tunnel, which needs no rights, and
# a gateway that runs on the same computer.
if(BUILD_TESTING AND NOT WIN32)
    set(ikev2_tests "${PROJECT_SOURCE_DIR}/tests/ikev2")
    add_executable(ocgui-ikev2-dry ${ikev2_sources} platform_none.c)
    target_link_libraries(ocgui-ikev2-dry PRIVATE ikev2-strongswan)
    # Next to the library these are linked with; the program itself has its own.
    get_filename_component(ikev2_modules "${ikev2_crypto}" DIRECTORY)
    set(ikev2_modules "OCGUI_OPENSSL_MODULES=\"${ikev2_modules}/ossl-modules\"")
    target_compile_definitions(ocgui-ikev2-dry PRIVATE "${ikev2_modules}")
    add_executable(ikev2-test-gateway "${ikev2_tests}/test_gateway.c" addresses.c crypto.c networks.c platform_none.c probe.c userland.c)
    target_link_libraries(ikev2-test-gateway PRIVATE ikev2-strongswan)
    target_compile_definitions(ikev2-test-gateway PRIVATE "${ikev2_modules}")
    set_target_properties(ocgui-ikev2-dry ikev2-test-gateway PROPERTIES C_STANDARD 11 C_EXTENSIONS ON
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/bin")
endif()
