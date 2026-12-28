find_package(Qt6 REQUIRED COMPONENTS Test)
add_executable(dns-bootstrap-tests WindowsDnsBootstrapTest.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(dns-bootstrap-tests PRIVATE ../src)
target_link_libraries(dns-bootstrap-tests Qt6::Core Qt6::Network Qt6::Test)
if(WIN32)
    target_link_libraries(dns-bootstrap-tests ws2_32 iphlpapi)
endif()
add_test(NAME dns-bootstrap-parser COMMAND dns-bootstrap-tests)
# A hash costs no memory that stays, however many of them the service makes.
add_executable(digest-tests DigestTest.cpp)
target_include_directories(digest-tests PRIVATE ../src)
target_compile_definitions(digest-tests PRIVATE OCGUI_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(digest-tests Qt6::Core Qt6::Test)
if(WIN32)
    target_link_libraries(digest-tests psapi)
endif()
add_test(NAME digest COMMAND digest-tests)

# Blocking outside the office: the administrator's file and the rules. Both are
# the same on every system and need neither a network nor a firewall.
set(office_sources ../src/OfficePolicy.cpp ../src/OfficeLogic.cpp)
add_executable(office-tests OfficeTest.cpp ${office_sources})
if(WIN32)
    # OfficePolicy.cpp asks who may write the file.
    target_sources(office-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(office-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(office-tests PRIVATE ../src)
target_link_libraries(office-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME office-rules COMMAND office-tests)
# The same rules on random days: networks, sleep, restarts, servers that fail.
add_executable(service-log-tests ServiceLogTest.cpp ../src/ServiceLog.cpp)
target_include_directories(service-log-tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(service-log-tests Qt6::Core Qt6::Test)
add_test(NAME service-log COMMAND service-log-tests)
# Nothing that is written grows without end: the files that have no code of
# their own for it, and the log of the window.
add_executable(disk-limits-tests DiskLimitsTest.cpp ../src/DiskLimits.h ../src/FileLogger.cpp ../src/FileLogger.h ../src/logger.cpp ../src/logger.h)
target_include_directories(disk-limits-tests PRIVATE ${PROJECT_SOURCE_DIR}/src)
if(WIN32)
    # The program itself writes its log this way there: wide file names, which the compiled spdlog does not have.
    target_compile_definitions(disk-limits-tests PRIVATE SPDLOG_WCHAR_FILENAMES)
    target_link_libraries(disk-limits-tests Qt6::Core Qt6::Widgets Qt6::Test spdlog::spdlog_header_only)
else()
    target_link_libraries(disk-limits-tests Qt6::Core Qt6::Widgets Qt6::Test spdlog::spdlog)
endif()
add_test(NAME disk-limits COMMAND disk-limits-tests)

add_executable(office-walk-tests OfficeWalkTest.cpp ../src/OfficeLogic.cpp ../src/OfficePolicy.cpp)
if(WIN32)
    target_sources(office-walk-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(office-walk-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-walk-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(office-walk-tests PRIVATE ../src)
target_link_libraries(office-walk-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME office-random-days COMMAND office-walk-tests)
# The part that drives them, with made-up connections, servers and clocks.
add_executable(office-mode-tests OfficeModeTest.cpp ../src/OfficeMode.cpp ../src/OfficeMode.h ${office_sources})
if(WIN32)
    target_sources(office-mode-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(office-mode-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-mode-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(office-mode-tests PRIVATE ../src)
target_link_libraries(office-mode-tests Qt6::Core Qt6::Network Qt6::Concurrent Qt6::Test)
add_test(NAME office-mode COMMAND office-mode-tests)
# Printers and other devices at home while the block is on.
add_executable(local-networks-tests LocalNetworksTest.cpp ../src/LocalNetworks.cpp ../src/LocalNetworks.h ${office_sources})
if(WIN32)
    target_sources(local-networks-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(local-networks-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(local-networks-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(local-networks-tests PRIVATE ../src)
target_link_libraries(local-networks-tests Qt6::Core Qt6::Network Qt6::Concurrent Qt6::Test)
add_test(NAME local-networks COMMAND local-networks-tests)

# The question to a check server, with a TLS server of the test on the loopback
# interface.
add_executable(office-check-tests OfficeCheckTest.cpp ../src/OfficeCheck.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(office-check-tests PRIVATE ../src)
target_link_libraries(office-check-tests Qt6::Core Qt6::Network Qt6::Test ${GNUTLS_LIBRARY})
if(WIN32)
    target_compile_definitions(office-check-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-check-tests ws2_32 iphlpapi)
endif()
add_test(NAME office-check COMMAND office-check-tests)
# The question whether a network wants a login first, with a web server of the
# test on the loopback interface.
add_executable(portal-check-tests PortalCheckTest.cpp ../src/PortalCheck.cpp)
target_include_directories(portal-check-tests PRIVATE ../src)
target_link_libraries(portal-check-tests Qt6::Core Qt6::Network Qt6::Concurrent Qt6::Test)
add_test(NAME portal-check COMMAND portal-check-tests)
# Which connections there are: the rules with made-up computers of both systems,
# the news of changes, and a look at this computer.
add_executable(network-links-tests NetworkLinksTest.cpp ../src/NetworkLinksRules.cpp ../src/NetworkLinks.h)
target_include_directories(network-links-tests PRIVATE ../src)
target_link_libraries(network-links-tests Qt6::Core Qt6::Network Qt6::Test)
if(WIN32)
    target_sources(network-links-tests PRIVATE ../src/NetworkLinksWin.cpp)
    target_compile_definitions(network-links-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(network-links-tests ws2_32 iphlpapi)
else()
    target_sources(network-links-tests PRIVATE ../src/NetworkLinksMac.cpp)
    target_link_libraries(network-links-tests "-framework SystemConfiguration" "-framework CoreFoundation")
endif()
add_test(NAME network-links COMMAND network-links-tests)
if(WIN32)
    # Without this Qt tells only a debugger which check failed.
    set_tests_properties(office-check network-links PROPERTIES ENVIRONMENT "QT_FORCE_STDERR_LOGGING=1")
endif()

# The filters Windows gets for an office, as data. Loading them is tested with
# the real guard and an in-memory filtering platform instead of fwpuclnt.
add_executable(windows-office-guard-tests WindowsOfficeGuardTest.cpp ../src/OfficePolicy.cpp)
if(WIN32)
    target_sources(windows-office-guard-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(windows-office-guard-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(windows-office-guard-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
    add_executable(windows-guard-tests WindowsGuardTest.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp ../src/OfficePolicy.cpp)
    target_include_directories(windows-guard-tests PRIVATE ../src)
    target_compile_definitions(windows-guard-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(windows-guard-tests Qt6::Core Qt6::Network Qt6::Test iphlpapi advapi32 ws2_32 uuid)
    add_test(NAME windows-guard COMMAND windows-guard-tests)
    # No test by itself: windows_office_guard.py drives it on a disposable runner.
    add_executable(windows-guard-live WindowsGuardLive.cpp ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp ../src/OfficePolicy.cpp)
    target_include_directories(windows-guard-live PRIVATE ../src)
    target_compile_definitions(windows-guard-live PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(windows-guard-live Qt6::Core Qt6::Network fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(windows-office-guard-tests PRIVATE ../src)
target_link_libraries(windows-office-guard-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME windows-office-filters COMMAND windows-office-guard-tests)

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

# The commands for administrators, --office-policy-check and the others. The
# connections and the answers of the check servers are made up by the test.
add_executable(office-tool-tests OfficeToolTest.cpp ../src/OfficeTool.cpp ../src/OfficePolicy.cpp)
if(WIN32)
    target_sources(office-tool-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(office-tool-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-tool-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_include_directories(office-tool-tests PRIVATE ../src)
target_link_libraries(office-tool-tests Qt6::Core Qt6::Network Qt6::Concurrent Qt6::Test)
add_test(NAME office-tool COMMAND office-tool-tests)

# The report for support: the archive, what is taken out of the texts, what the
# tools of this system say.
find_package(Python3 COMPONENTS Interpreter)
add_executable(report-parts-tests ReportPartsTest.cpp ../src/SupportReport.cpp ../src/ZipWriter.cpp ../src/dialog/OfficeView.cpp
    ../src/OfficeDraft.cpp ../src/OfficePolicy.cpp)
target_include_directories(report-parts-tests PRIVATE ../src ../src/dialog)
target_compile_definitions(report-parts-tests PRIVATE OCGUI_PYTHON="${Python3_EXECUTABLE}")
target_link_libraries(report-parts-tests Qt6::Core Qt6::Network Qt6::Test)
if(WIN32)
    target_sources(report-parts-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(report-parts-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(report-parts-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
else()
    target_link_libraries(report-parts-tests "-framework SystemConfiguration" "-framework CoreFoundation")
endif()
add_test(NAME report-parts COMMAND report-parts-tests)
if(WIN32)
    set_tests_properties(report-parts PROPERTIES ENVIRONMENT "QT_FORCE_STDERR_LOGGING=1")
endif()

# Who controls the service: everyone at the computer, or one account.
add_executable(service-users-tests ServiceUsersTest.cpp ../src/ServiceUsers.cpp)
if(WIN32)
    target_sources(service-users-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp ../src/OfficePolicy.cpp)
    target_compile_definitions(service-users-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(service-users-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
else()
    target_link_libraries(service-users-tests "-framework SystemConfiguration" "-framework CoreFoundation" "-framework Security" bsm)
endif()
target_include_directories(service-users-tests PRIVATE ../src)
target_link_libraries(service-users-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME service-users COMMAND service-users-tests)

# office.json as the settings change it, and the way to the rights of an
# administrator up to the point where the system would ask for them.
add_executable(office-draft-tests OfficeDraftTest.cpp ../src/OfficeDraft.cpp ../src/OfficePolicy.cpp ../src/AdministratorCommand.cpp)
if(WIN32)
    target_sources(office-draft-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_compile_definitions(office-draft-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
    target_link_libraries(office-draft-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
endif()
target_compile_definitions(office-draft-tests PRIVATE OCGUI_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_include_directories(office-draft-tests PRIVATE ../src)
target_link_libraries(office-draft-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME office-draft COMMAND office-draft-tests)

# "Office network" in the settings, with a made-up computer behind it.
add_executable(office-network-tests OfficeNetworkTest.cpp ../src/dialog/OfficeNetwork.cpp ../src/dialog/OfficeNetworkDialog.cpp
    ../src/dialog/OfficeNetworkDialog.h ../src/dialog/OfficeView.cpp ../src/OfficeDraft.cpp ../src/OfficePolicy.cpp)
if(WIN32)
    target_sources(office-network-tests PRIVATE ../src/WindowsSystemService.cpp ../src/ServiceLog.cpp ../src/NetworkGuardWin.cpp ../src/WindowsDnsBootstrap.cpp)
    target_link_libraries(office-network-tests fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
    target_compile_definitions(office-network-tests PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
else()
    target_link_libraries(office-network-tests "-framework SystemConfiguration" "-framework CoreFoundation")
endif()
target_compile_definitions(office-network-tests PRIVATE OCGUI_SYSTEM_SERVERS="")
target_include_directories(office-network-tests PRIVATE ../src ../src/dialog)
target_link_libraries(office-network-tests Qt6::Widgets Qt6::Network Qt6::Concurrent Qt6::Test)
add_test(NAME office-network COMMAND office-network-tests -platform offscreen)
# Laptop screens at 125, 175 or 200 %. The path has no colon: the platform takes its options apart at them.
foreach(screen small-screen smaller-screen)
    add_test(NAME office-network-${screen} COMMAND office-network-tests -platform offscreen:configfile=${screen}.json theWindowFitsTheScreen everyLineHasItsPlace
            aFileThatSaysEverythingHasItsPlace whatSavingDoesIsNeverOutOfSight manyAnswersScroll
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})
endforeach()

# IKEv2: which routes come out of the networks a gateway names.
add_executable(ikev2-networks-tests ikev2/networks_test.c ../src/ikev2/networks.c)
target_include_directories(ikev2-networks-tests PRIVATE ../src/ikev2)
add_test(NAME ikev2-networks COMMAND ikev2-networks-tests)

if(NOT APPLE)
    return()
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_executable(ikev2-names-tests ikev2/names_test.c ../src/ikev2/names.c ../src/ikev2/gateway.c ../src/ikev2/networks.c ../src/ikev2/platform_none.c)
target_include_directories(ikev2-names-tests PRIVATE ../src/ikev2)
add_test(NAME ikev2-names COMMAND ikev2-names-tests)
if(APPLE)
    # Asks the system of this Mac about its routes; changes nothing.
    add_executable(ikev2-way-tests ikev2/way_test.c ../src/ikev2/platform_mac.c ../src/ikev2/networks.c)
    target_include_directories(ikev2-way-tests PRIVATE ../src/ikev2)
    target_link_libraries(ikev2-way-tests "-framework SystemConfiguration" "-framework CoreFoundation")
    set_target_properties(ikev2-way-tests PROPERTIES C_STANDARD 11 C_EXTENSIONS ON)
    add_test(NAME ikev2-way COMMAND ikev2-way-tests)
endif()
add_executable(ikev2-exchange-tests ikev2/exchange_test.c ../src/ikev2/exchange.c)
target_include_directories(ikev2-exchange-tests PRIVATE ../src/ikev2)
add_test(NAME ikev2-exchange COMMAND ikev2-exchange-tests)
add_executable(ikev2-thinlog-tests ikev2/thinlog_test.c ../src/ikev2/thinlog.c)
target_include_directories(ikev2-thinlog-tests PRIVATE ../src/ikev2)
add_test(NAME ikev2-thinlog COMMAND ikev2-thinlog-tests)
add_executable(ikev2-probe-tests ikev2/probe_test.c ../src/ikev2/probe.c)
target_include_directories(ikev2-probe-tests PRIVATE ../src/ikev2)
add_test(NAME ikev2-probe COMMAND ikev2-probe-tests)
# The whole conversation with a gateway on this computer, without a tunnel.
if(TARGET ocgui-ikev2-dry)
    add_test(NAME ikev2-engine COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/ikev2/engine_test.py
        $<TARGET_FILE:ocgui-ikev2-dry> $<TARGET_FILE:ikev2-test-gateway>)
    # The one of the system: that of the dependencies has no settings to read.
    set_tests_properties(ikev2-engine PROPERTIES ENVIRONMENT "OPENSSL=/usr/bin/openssl")
endif()
add_test(NAME recovery-script-safety COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/recovery_script_test.py)
add_test(NAME installer-script-safety COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/installer_scripts_test.py)
# The check server for administrators: keys, the trial server, the nginx example.
add_test(NAME office-kit COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/office_kit_test.py)
# The server for the logs the program sends: on the loopback interface, on ports that are free.
add_test(NAME log-server COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/log_server_test.py)
# Both compare with what the application itself does.
set_tests_properties(installer-script-safety office-kit PROPERTIES
    ENVIRONMENT "OCGUI_PROGRAM=$<TARGET_FILE:${PROJECT_NAME}>;OCGUI_GNUTLS_LIBRARY=${GNUTLS_LIBRARY}")
add_test(NAME vpnc-gateway-route COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/vpnc_gateway_route_test.py)
# What the scenarios for a disposable Mac take for a desktop, against ServiceUsers.h.
add_test(NAME mac-session COMMAND ${Python3_EXECUTABLE} ${CMAKE_CURRENT_SOURCE_DIR}/mac_session_test.py)
add_executable(killswitch-tests MacKillSwitchTest.cpp ../src/NetworkGuardMac.cpp ../src/MacPfStates.cpp ../src/MacDnsBootstrap.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(killswitch-tests PRIVATE ../src)
target_link_libraries(killswitch-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME killswitch-safety COMMAND killswitch-tests)

# Blocking outside the office: the exceptions in the block and the fuse.
add_executable(office-guard-tests MacOfficeGuardTest.cpp ../src/NetworkGuardMac.cpp ../src/MacPfStates.cpp ../src/MacDnsBootstrap.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(office-guard-tests PRIVATE ../src)
target_link_libraries(office-guard-tests Qt6::Core Qt6::Network Qt6::Test)
add_test(NAME office-guard COMMAND office-guard-tests)

# The log of the service for a server of the company: what is sent and when,
# and the way there, with a name server and a TLS server of the test on the
# loopback interface.
add_executable(log-ship-tests LogShipTest.cpp ../src/LogShip.cpp ../src/LogSend.cpp ../src/LogShipper.cpp ../src/LogShipper.h
    ../src/OfficeMode.cpp ../src/OfficeMode.h ${office_sources} ../src/ServiceLog.cpp ../src/WindowsDnsBootstrap.cpp
    ../src/SupportReport.cpp ../src/ZipWriter.cpp ../src/dialog/OfficeView.cpp ../src/OfficeDraft.cpp)
target_include_directories(log-ship-tests PRIVATE ../src ../src/dialog)
# One test starts contrib/log-server, when this tree has it.
target_compile_definitions(log-ship-tests PRIVATE OCGUI_PYTHON="${Python3_EXECUTABLE}" OCGUI_SOURCE_DIR="${PROJECT_SOURCE_DIR}" OCGUI_COUNT_DIGESTS)
target_link_libraries(log-ship-tests Qt6::Core Qt6::Network Qt6::Concurrent Qt6::Test ${GNUTLS_LIBRARY}
    "-framework SystemConfiguration" "-framework CoreFoundation")
add_test(NAME log-ship COMMAND log-ship-tests)

# The report for support as a whole: the log the service gives away, a made-up
# service that answers, is silent or stops halfway, and the window.
add_executable(report-tests ReportTest.cpp ../src/ReportMaker.cpp ../src/ReportMaker.h ../src/ServiceLogReader.cpp ../src/ServiceLog.cpp ../src/SupportReport.cpp ../src/ZipWriter.cpp
    ../src/dialog/ReportDialog.cpp ../src/dialog/ReportDialog.h ../src/dialog/OfficeView.cpp ../src/NetworkClient.cpp ../src/NetworkClient.h
    ../src/OfficeDraft.cpp ../src/OfficePolicy.cpp ../src/FileLogger.cpp ../src/FileLogger.h ../src/logger.cpp ../src/logger.h)
target_include_directories(report-tests PRIVATE ../src ../src/dialog ${PROJECT_BINARY_DIR}/src)
target_compile_definitions(report-tests PRIVATE OCGUI_PYTHON="${Python3_EXECUTABLE}")
target_link_libraries(report-tests Qt6::Core Qt6::Gui Qt6::Widgets Qt6::Network Qt6::Concurrent Qt6::Test spdlog::spdlog
    "-framework SystemConfiguration" "-framework CoreFoundation" objc)
add_test(NAME report COMMAND report-tests -platform offscreen)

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
target_compile_definitions(killswitch-ui-tests PRIVATE OCGUI_SYSTEM_SERVERS="${CMAKE_CURRENT_BINARY_DIR}/no-servers.json")
target_include_directories(killswitch-ui-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
# One test reads the service sources: every error text in them must have a translation.
target_compile_definitions(killswitch-ui-tests PRIVATE OCGUI_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
target_link_libraries(killswitch-ui-tests ${gui_libraries} Qt6::Test)
set_target_properties(killswitch-ui-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME killswitch-ui COMMAND killswitch-ui-tests -platform offscreen)

# The block outside the office as a person meets it: the shipped main window
# with a made-up service that says every state there is.
add_executable(office-ui-tests OfficeUiTest.cpp ${gui_test_sources})
add_dependencies(office-ui-tests build_timestamp git_revision)
target_compile_definitions(office-ui-tests PRIVATE OCGUI_SYSTEM_SERVERS="${CMAKE_CURRENT_BINARY_DIR}/no-servers.json")
target_include_directories(office-ui-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
target_link_libraries(office-ui-tests ${gui_libraries} Qt6::Test)
set_target_properties(office-ui-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME office-ui COMMAND office-ui-tests -platform offscreen)

# The service's status contract and the way a session walks through pinned
# gateway addresses, with the real VPN library and an in-memory PF.
add_executable(service-contract-tests ServiceContractTest.cpp ${gui_test_sources})
add_dependencies(service-contract-tests build_timestamp git_revision)
target_compile_definitions(service-contract-tests PRIVATE OCGUI_SYSTEM_SERVERS="${CMAKE_CURRENT_BINARY_DIR}/no-servers.json")
target_include_directories(service-contract-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
target_link_libraries(service-contract-tests ${gui_libraries} Qt6::Test)
set_target_properties(service-contract-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME service-contract COMMAND service-contract-tests -platform offscreen)

# IKEv2 and OpenConnect at one address: the service with the real engine and
# the real VPN library, against two servers on this computer.
if(TARGET ocgui-ikev2-dry)
    add_executable(ikev2-service-tests Ikev2ServiceTest.cpp ${gui_test_sources})
    add_dependencies(ikev2-service-tests build_timestamp git_revision ocgui-ikev2-dry ikev2-test-gateway)
    target_compile_definitions(ikev2-service-tests PRIVATE OCGUI_SYSTEM_SERVERS="${CMAKE_CURRENT_BINARY_DIR}/no-servers.json"
        IKEV2_ENGINE="$<TARGET_FILE:ocgui-ikev2-dry>" IKEV2_GATEWAY="$<TARGET_FILE:ikev2-test-gateway>")
    target_include_directories(ikev2-service-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
    target_link_libraries(ikev2-service-tests ${gui_libraries} Qt6::Test)
    # A folder of its own: the list of trusted authorities lies beside it, as in the application.
    set_target_properties(ikev2-service-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog"
        RUNTIME_OUTPUT_DIRECTORY "${PROJECT_BINARY_DIR}/ikev2-service/MacOS")
    add_test(NAME ikev2-service COMMAND ikev2-service-tests)
endif()

# "Block outside the office" from the command of the window to the rules.
add_executable(office-service-tests OfficeServiceTest.cpp ${gui_test_sources})
add_dependencies(office-service-tests build_timestamp git_revision)
target_compile_definitions(office-service-tests PRIVATE OCGUI_SYSTEM_SERVERS="${CMAKE_CURRENT_BINARY_DIR}/no-servers.json")
target_include_directories(office-service-tests PRIVATE ../src ${PROJECT_BINARY_DIR}/src)
target_link_libraries(office-service-tests ${gui_libraries} Qt6::Test)
set_target_properties(office-service-tests PROPERTIES AUTOUIC_SEARCH_PATHS "${PROJECT_SOURCE_DIR}/src/dialog")
add_test(NAME office-service COMMAND office-service-tests)
# The random events are half of the time; on their own they run next to the rest.
set_tests_properties(office-service PROPERTIES ENVIRONMENT "OFFICE_NO_WALK=1")
add_test(NAME office-service-random COMMAND office-service-tests theFirewallFollowsWhateverHappens)
# A day of the timers of the service in some seconds; OFFICE_DAYS=7 is a week.
add_test(NAME office-service-days COMMAND office-service-tests daysOfLooksTakeNoMemory)
set_tests_properties(office-service-days PROPERTIES ENVIRONMENT "OFFICE_DAYS=1")

# Explicit read-only manual probe; never run as part of the offline test suite.
add_executable(gateway-probe GatewayProbe.cpp ../src/NetworkGuardMac.cpp ../src/MacPfStates.cpp ../src/MacDnsBootstrap.cpp ../src/WindowsDnsBootstrap.cpp)
target_include_directories(gateway-probe PRIVATE ../src ${PROJECT_BINARY_DIR}/src ${OPENCONNECT_INCLUDE_DIRS})
target_link_directories(gateway-probe PRIVATE ${OPENCONNECT_LIBRARY_DIRS})
target_link_libraries(gateway-probe Qt6::Core Qt6::Network ${OPENCONNECT_LIBRARIES})
