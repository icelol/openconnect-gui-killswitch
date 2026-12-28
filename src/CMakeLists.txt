set(CMAKE_VERBOSE_MAKEFILE ON)

set_property(SOURCE ${PROJECT_NAME}.cpp PROPERTY SKIP_AUTOGEN ON)
set_property(SOURCE timestamp.cpp PROPERTY SKIP_AUTOGEN ON)

set(${PROJECT_NAME}_SRCS
    openconnect-gui.qrc
    cert.cpp
    common.h
    config.h.in
    cryptdata.cpp
    dialog/MyCertMsgBox.cpp
    dialog/MyInputDialog.cpp
    dialog/MyMsgBox.cpp
    dialog/ServerSettingsDialog.cpp
    dialog/ServerSettingsDialog.h
    dialog/NewProfileDialog.cpp
    dialog/NewProfileDialog.ui
    dialog/logdialog.cpp
    dialog/logdialog.ui
    dialog/VpnProtocolModel.cpp
    dialog/mainwindow.cpp
    dialog/mainwindow.ui
    gtdb.cpp
    key.cpp
    keypair.cpp
    main.cpp
    server_storage.cpp

    timestamp.cpp

    vpninfo.cpp

    logger.cpp

    FileLogger.cpp
    OcSettings.h
    Ikev2Session.cpp
    Ikev2Session.h
    ServerDoor.cpp
    ServerDoor.h
    NetworkService.cpp
    NetworkService.h
    ServiceLog.cpp
    ServiceLog.h
    NetworkClient.cpp
    NetworkClient.h
    ReportMaker.cpp
    ReportMaker.h
    ServiceLogReader.cpp
    ServiceLogReader.h
    SupportReport.cpp
    SupportReport.h
    ZipWriter.cpp
    ZipWriter.h
    VpnCallbacks.h
    VpnTunnelParameters.h
    VpnOptions.h
    DefaultServers.h
    Lang.h
    dialog/KillSwitchToggle.h
    dialog/Appearance.h
    dialog/SettingRow.h
    dialog/TrayPanel.h
    dialog/SavedPassword.h
    dialog/SecretPrompt.h
    dialog/Motion.cpp
    dialog/Motion.h
    dialog/PowerButton.h
    dialog/RouteStrip.h
    dialog/StepIndicator.h
    dialog/ServerListView.h
    dialog/ReportDialog.cpp
    dialog/ReportDialog.h
    dialog/OfficeView.cpp
    dialog/OfficeView.h
    dialog/ConnectionWay.cpp
    dialog/ConnectionWay.h
    dialog/OfficeChoice.h
    dialog/OfficeOpenDialog.h
    dialog/OfficeSettings.h
    dialog/LocalSettings.h
    dialog/OfficeNetwork.cpp
    dialog/OfficeNetwork.h
    dialog/OfficeNetworkDialog.cpp
    dialog/OfficeNetworkDialog.h
    dialog/OfficeJournal.h
    dialog/OtherAccount.h
    dialog/OutsidePanel.cpp
    dialog/OutsidePanel.h
    dialog/PortalCard.h
    NetworkGuard.h
    Digest.h
    OfficeTypes.h
    OfficePolicy.cpp
    OfficePolicy.h
    OfficeLogic.cpp
    OfficeLogic.h
    OfficeCheck.cpp
    OfficeCheck.h
    OfficeMode.cpp
    OfficeMode.h
    OfficeFirewall.h
    LocalNetwork.h
    LocalNetworks.cpp
    LocalNetworks.h
    ServiceFile.h
    DiskLimits.h
    OfficeSystem.cpp
    PortalCheck.cpp
    PortalCheck.h
    PortalWatch.cpp
    PortalWatch.h
    NetworkServicePortal.cpp
    LogShip.cpp
    LogShip.h
    LogSend.cpp
    LogSend.h
    LogShipper.cpp
    LogShipper.h
    NetworkServiceLogs.cpp
    OfficeTool.cpp
    OfficeTool.h
    ServiceUsers.cpp
    ServiceUsers.h
    OfficeDraft.cpp
    OfficeDraft.h
    AdministratorCommand.cpp
    AdministratorCommand.h
    NetworkLinks.h
    NetworkLinksNews.h
    NetworkLinksRules.cpp
    NetworkLinksRules.h
    MacBootGuard.h
    SecretStore.cpp
    SecretStore.h
    SecretStoreCompletion.h
)

if(WIN32)
    list(APPEND ${PROJECT_NAME}_SRCS NetworkGuardWin.cpp NetworkLinksWin.cpp WindowsSystemService.cpp WindowsSystemService.h WindowsDnsBootstrap.cpp WindowsDnsBootstrap.h)
    # The remembered VPN password: Credential Manager and Windows Hello.
    list(APPEND ${PROJECT_NAME}_SRCS SecretStoreWin.cpp)
    # Calls into Windows through hand-declared interfaces: the compiler must not
    # reason about which classes implement them (see SecretStoreWin.cpp).
    set_source_files_properties(SecretStoreWin.cpp PROPERTIES COMPILE_OPTIONS "-fno-devirtualize;-fno-devirtualize-speculatively")
else()
    # The remembered VPN password: the login keychain and LocalAuthentication.
    # Objective-C++; the C++ compiler takes a .mm file as such, so no second
    # language is enabled for the project. The file needs ARC.
    list(APPEND ${PROJECT_NAME}_SRCS SecretStoreMac.mm MacRelaunch.mm MacRelaunch.h)
    set_source_files_properties(SecretStoreMac.mm PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
    # WindowsDnsBootstrap.cpp: its portable, fuzzed DNS reply parser is reused by MacDnsBootstrap.
    list(APPEND ${PROJECT_NAME}_SRCS NetworkGuardMac.cpp NetworkLinksMac.cpp MacDnsBootstrap.cpp MacDnsBootstrap.h MacPfStates.cpp
        WindowsDnsBootstrap.cpp WindowsDnsBootstrap.h
        MacPreferencesMigration.cpp MacPreferencesMigration.h MacBootGuard.cpp)
endif()

set_source_files_properties(
    ${PROJECT_NAME}.cpp
    timestamp.cpp
    PROPERTIES
        GENERATED true
)

configure_file(
    config.h.in
    config.h
    @ONLY
)

if(MINGW)
    list(APPEND ${PROJECT_NAME}_RESOURCES
        ${PROJECT_NAME}.rc.in
        ${PROJECT_NAME}.rc
    )

    set_source_files_properties(
       ${PROJECT_NAME}.rc
        PROPERTIES
            GENERATED true
    )
endif()
if(APPLE)
    list(APPEND ${PROJECT_NAME}_RESOURCES
        Resources/mono_lock.icns
        ${OPENCONNECT_VPNC_SCRIPT}
    )
    set_source_files_properties(
        Resources/mono_lock.icns
        ${OPENCONNECT_VPNC_SCRIPT}
            PROPERTIES MACOSX_PACKAGE_LOCATION Resources
    )
endif()

add_executable(${PROJECT_NAME}
    ${${PROJECT_NAME}_SRCS}
    ${${PROJECT_NAME}_RESOURCES}
)

if(MINGW)
    add_definitions(-DSPDLOG_WCHAR_FILENAMES)

    add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different ${CMAKE_BINARY_DIR}/external/vpnc-script.js $<TARGET_FILE_DIR:${PROJECT_NAME}>
        COMMENT "Deploying vpnc-script..."
        VERBATIM
    )

    add_dependencies(${PROJECT_NAME}
        vpnc-scripts-${vpnc-scripts-TAG}
    )

    set_target_properties(${PROJECT_NAME} PROPERTIES
        WIN32_EXECUTABLE true
    )

    target_link_libraries (${PROJECT_NAME}
        # system libraries
        wsock32
    )
endif()

#code signing
if(SIGN_EXE STREQUAL "true")
    add_custom_command(
        TARGET ${PROJECT_NAME} POST_BUILD
        COMMAND sh -c "${CMAKE_SOURCE_DIR}/contrib/sign.sh \"$<TARGET_FILE:${PROJECT_NAME}>\""
        COMMENT "Signing executable ..."
        VERBATIM
    )
endif()

if(WIN32 AND NOT CMAKE_CROSSCOMPILING AND NOT OCGUI_SYSTEM_DEPS)
    add_dependencies(${PROJECT_NAME}
        openconnect-devel-${openconnect-TAG}
        openconnect-${openconnect-TAG}
    )

    target_link_libraries (${PROJECT_NAME}
        # 3rd party dependencies
        openconnect::gmp
        openconnect::gnutls
        openconnect::hogweed
        openconnect::nettle
        openconnect::openconnect
        openconnect::p11-kit
        openconnect::stoken
        openconnect::xml2
    )
else()
    target_link_libraries (${PROJECT_NAME}
        ${OPENCONNECT_LIBRARIES}
        ${GNUTLS_LIBRARY}
    )
endif()
if(WIN32)
    target_link_libraries(${PROJECT_NAME} fwpuclnt iphlpapi advapi32 secur32 wtsapi32 ws2_32 ole32 shell32 uuid rpcrt4)
    # SecretStoreWin.cpp: the system's credential prompt.
    target_link_libraries(${PROJECT_NAME} credui)
    target_compile_definitions(${PROJECT_NAME} PRIVATE NOMINMAX WIN32_LEAN_AND_MEAN UNICODE _UNICODE _WIN32_WINNT=0x0A00 WINVER=0x0A00)
endif()

if(APPLE)
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/Resources/${PROJECT_NAME}.plist.in
        ${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}.plist
        @ONLY
    )
    set_target_properties(${PROJECT_NAME} PROPERTIES
        MACOSX_BUNDLE true
        OUTPUT_NAME ${PRODUCT_NAME_SHORT}
        MACOSX_BUNDLE_INFO_PLIST "${CMAKE_CURRENT_BINARY_DIR}/${PROJECT_NAME}.plist"
        MACOSX_BUNDLE_BUNDLE_NAME ${PRODUCT_NAME_SHORT}
        MACOSX_BUNDLE_BUNDLE_VERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}.${PROJECT_VERSION_PATCH}"
        MACOSX_BUNDLE_COPYRIGHT "${PRODUCT_NAME_COPYRIGHT_SHORT}"
        MACOSX_BUNDLE_GUI_IDENTIFIER net.openconnect-vpn.gui.killswitch
        MACOSX_BUNDLE_ICON_FILE mono_lock.icns
        MACOSX_BUNDLE_INFO_STRING ${PRODUCT_NAME_LONG}
    )
endif()


# common stuff to link...
if(WIN32 AND OCGUI_SYSTEM_DEPS)
    # MSYS2's compiled spdlog uses narrow filenames. Header-only keeps the
    # existing UTF-16 Windows log paths without an incompatible DLL ABI.
    set(OCGUI_SPDLOG_TARGET spdlog::spdlog_header_only)
else()
    set(OCGUI_SPDLOG_TARGET spdlog::spdlog)
endif()
target_link_libraries (${PROJECT_NAME}
    ${OCGUI_SPDLOG_TARGET}
    qt-solutions::qtsingleapplication

    Qt6::Core
    Qt6::Gui
    Qt6::Widgets
    Qt6::Network
    Qt6::Concurrent
    Qt6::Svg
    Qt6::StateMachine
)

if(UNIX)
    target_link_libraries(${PROJECT_NAME}
        Threads::Threads
    )
    if(APPLE)
        target_link_libraries (${PROJECT_NAME}
            ${SECURITY_LIBRARY}
            "-framework CoreFoundation"
            # NetworkLinksMac.cpp: the news that a connection changed.
            "-framework SystemConfiguration"
            # ServiceUsers.cpp: the login session of a caller.
            bsm
            # dialog/Motion.cpp asks the system about "reduce motion".
            objc
            # SecretStoreMac.mm: the confirmation of the person.
            "-framework LocalAuthentication"
            # MacRelaunch.mm: the login item is the only start at sign-in.
            "-framework AppKit"
            "-framework Foundation"
        )
    endif()
endif()

# install executable
install(TARGETS ${PROJECT_NAME}
    RUNTIME DESTINATION . COMPONENT App
    BUNDLE DESTINATION . COMPONENT App
    LIBRARY DESTINATION . COMPONENT App
)

# fixup the bundle
get_target_property(QT_LIBRARY_DIR Qt6::Core LOCATION)
get_filename_component(QT_LIBRARY_DIR ${QT_LIBRARY_DIR} PATH)
list(APPEND libSearchDirs ${QT_LIBRARY_DIR})

if(MINGW)
    set(APPS "\${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.exe")
    list(APPEND libSearchDirs ${CMAKE_RUNTIME_OUTPUT_DIRECTORY})

    # Qt Platform Plugin
    install(FILES
        ${_qwindows_dll}
        DESTINATION plugins/platforms
        COMPONENT App
    )
    # Qt schannel plugin
    install(FILES
        ${_schannel_dll}
        DESTINATION plugins/tls
        COMPONENT App
    )
    install(FILES
        ${CMAKE_SOURCE_DIR}/nsis/qt.conf
        DESTINATION .
        COMPONENT App
    )

    set(additionalLib ${_qwindows_dll})
    if(Qt6Core_VERSION VERSION_GREATER_EQUAL "6.0")
        install(FILES
            ${_qwinstyle_dylib}
            DESTINATION plugins/styles
            COMPONENT App
        )
    endif()
elseif(APPLE)
    set(APPS "\${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app")
    list(APPEND libSearchDirs "")

    # Qt Platform Plugin
    install(FILES
        ${_qcocoa_dylib}
        DESTINATION ${PROJECT_NAME}.app/Contents/PlugIns/platforms
        COMPONENT App
    )
    set(additionalLib \${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app/Contents/PlugIns/platforms/libqcocoa.dylib)
    if(Qt6Core_VERSION VERSION_GREATER_EQUAL "6.0")
        install(FILES
            ${_qmacstyle_dylib}
            DESTINATION ${PROJECT_NAME}.app/Contents/PlugIns/styles
            COMPONENT App
        )
        set(additionalLib
            ${additionalLib}
            \${CMAKE_INSTALL_PREFIX}/${PROJECT_NAME}.app/Contents/PlugIns/styles/libqmacstyle.dylib
        )
    endif()
    install(FILES
        ${CMAKE_SOURCE_DIR}/bundle/qt.conf
        DESTINATION ${PROJECT_NAME}.app/Contents/Resources
        COMPONENT App
    )
else()
    message(STATUS "Nothing to bundle...")
endif()

if(MINGW)
    #wintun
    install(FILES
        ${CMAKE_BINARY_DIR}/bin/wintun.dll
        DESTINATION .
        COMPONENT App
    )
endif()

install(CODE "
    include(BundleUtilities)
    if(APPLE)
        set(BU_CHMOD_BUNDLE_ITEMS on)
    endif()
    fixup_bundle(\"${APPS}\" \"${additionalLib}\" \"${libSearchDirs}\")
    " COMPONENT App
)
