find_package(Qt6 REQUIRED COMPONENTS Test)
add_executable(dns-bootstrap-tests WindowsDnsBootstrapTest.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(dns-bootstrap-tests PRIVATE ../src)
target_link_libraries(dns-bootstrap-tests Qt6::Core Qt6::Network Qt6::Test)
if(WIN32)
    target_link_libraries(dns-bootstrap-tests ws2_32 iphlpapi)
endif()
add_test(NAME dns-bootstrap-parser COMMAND dns-bootstrap-tests)

# The remembered VPN password: how a key is made, what is refused before any
# store is asked, and a round trip through the real system store under a
# throw-away name. No system prompt is ever shown by it.
if(APPLE)
    set(secret_store_platform "${PROJECT_SOURCE_DIR}/src/SecretStoreMac.mm")
    # Source properties belong to a directory: said again here for this test and
    # for the two below that compile the sources of the interface.
    set_source_files_properties("${secret_store_platform}" PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
else()
    set(secret_store_platform "${PROJECT_SOURCE_DIR}/src/SecretStoreWin.cpp")
    # As in src/CMakeLists.txt: calls into Windows through hand-declared interfaces.
    set_source_files_properties("${secret_store_platform}" PROPERTIES COMPILE_OPTIONS "-fno-devirtualize;-fno-devirtualize-speculatively")
endif()
add_executable(secret-store-tests SecretStoreTest.cpp ../src/SecretStore.cpp "${secret_store_platform}")
target_include_directories(secret-store-tests PRIVATE ../src)
target_link_libraries(secret-store-tests Qt6::Core Qt6::Test)
if(APPLE)
    target_link_libraries(secret-store-tests "-framework Security" "-framework LocalAuthentication"
        "-framework Foundation" "-framework CoreFoundation")
else()
    target_link_libraries(secret-store-tests Qt6::Widgets credui advapi32 ole32)
    target_compile_definitions(secret-store-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
endif()
add_test(NAME secret-store COMMAND secret-store-tests)

if(NOT APPLE)
    return()
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_test(NAME recovery-script-safety COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/recovery_script_test.py)
add_test(NAME installer-script-safety COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/installer_scripts_test.py)
add_test(NAME vpnc-gateway-route COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/vpnc_gateway_route_test.py)
add_executable(killswitch-tests MacKillSwitchTest.cpp ../src/NetworkGuardMac.cpp ../src/MacPfStates.cpp ../src/MacDnsBootstrap.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(killswitch-tests PRIVATE ../src)
target_link_libraries(killswitch-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME killswitch-safety COMMAND killswitch-tests)

# Exercise the shipped main window with an injected PF runner. No live firewall,
# VPN socket, credentials, or normal user settings are used by these tests.
get_target_property(gui_sources ${PROJECT_NAME} SOURCES)
set(gui_test_sources)
foreach(source IN LISTS gui_sources)
    if(NOT source STREQUAL "main.cpp")
        if(source STREQUAL "timestamp.cpp")
            list(APPEND gui_test_sources "${PROJECT_BINARY_DIR}/src/timestamp.cpp")
        elseif(IS_ABSOLUTE "${source}")
            list(APPEND gui_test_sources "${source}")
        else()
            list(APPEND gui_test_sources "${PROJECT_SOURCE_DIR}/src/${source}")
        endif()
    endif()
endforeach()
get_target_property(gui_libraries ${PROJECT_NAME} LINK_LIBRARIES)
set_source_files_properties("${PROJECT_BINARY_DIR}/src/timestamp.cpp" PROPERTIES GENERATED TRUE)
add_executable(killswitch-ui-tests KillSwitchUiTest.cpp ${gui_test_sources})
add_dependencies(killswitch-ui-tests build_timestamp git_revision)
target_include_directories(killswitch-ui-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
# One test reads the service sources: every error text in them must have a translation.
target_compile_definitions(killswitch-ui-tests PRIVATE OCGUI_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(killswitch-ui-tests ${gui_libraries} Qt6::Test)
set_target_properties(killswitch-ui-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME killswitch-ui COMMAND killswitch-ui-tests -platform offscreen)

# The service's status contract and the way a session walks through pinned
# gateway addresses, with the real VPN library and an in-memory PF.
add_executable(service-contract-tests ServiceContractTest.cpp ${gui_test_sources})
add_dependencies(service-contract-tests build_timestamp git_revision)
target_include_directories(service-contract-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
target_link_libraries(service-contract-tests ${gui_libraries} Qt6::Test)
set_target_properties(service-contract-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME service-contract COMMAND service-contract-tests -platform offscreen)

# Explicit read-only manual probe; never run as part of the offline test suite.
add_executable(gateway-probe GatewayProbe.cpp ../src/NetworkGuardMac.cpp ../src/MacPfStates.cpp ../src/MacDnsBootstrap.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(gateway-probe PRIVATE ../src ${PROJECT_BINARY_DIR}/src ${OPENCONNECT_INCLUDE_DIRS})
target_link_directories(gateway-probe PRIVATE ${OPENCONNECT_LIBRARY_DIRS})
target_link_libraries(gateway-probe Qt6::Core Qt6::Network ${OPENCONNECT_LIBRARIES})
