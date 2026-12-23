History of user-visible changes.

## [v1.4.1](docs/releases/v1.4.1.md)

- Windows: the application crashed when the password prompt was due, so connecting was impossible. The compiler had turned the calls that ask Windows about Windows Hello into calls to address 0; the hand-written declarations of the system interfaces were moved out of the unnamed namespace, and the Windows build now checks the finished program for such calls.
- Documentation: with Smart App Control turned on, Windows 11 does not run the unsigned installer.

## [v1.4.0](docs/releases/v1.4.0.md)

- Kill switch: it is no longer turned on before the VPN server's address is known. If the name does not resolve, the block is not enabled and the network stays open; with the block already on, the window keeps the reason and the ways out on screen.
- Kill switch: every address of the VPN server is tried in turn (up to four, 18 seconds each); the one that answered is remembered first. Before, only the first address was ever used.
- Kill switch: the name lookup under the block asks all system DNS servers at once, repeats twice and ends within 3 seconds.
- Kill switch: no dead ends — a failed state cleanup is retried, verification continues after a failure, a saved ON that is not active is applied on Connect, a failed enable is not kept as ON, a Connect queued behind a failed enable is refused instead of running unprotected.
- macOS: turning the block on while the VPN is connected re-establishes the session at once without a new login; connecting to another server whose name does not resolve no longer erases the pinned addresses of the current one.
- Installer and upgrade: a saved ON with no server address and no loaded rules is left OFF; the service opens its control channel before it restores the block.
- Service log lines carry date and time, the reasons of block errors, every name lookup and every connection attempt.
- `recover-killswitch.sh` treated every valid saved state as damaged; fixed.
- Interface: two-pane window — server list on the left; a large round button with a state ring, connection steps and a "this Mac — VPN — Internet" route strip on the right; short explanatory animation with an application setting to turn it off; the tray panel restyled to match.
- Interface: confirmation before the block is turned on with no server chosen; the real reason of a failed connection is shown with the block on; block messages in Russian that stay until the next action; a separate "no contact with the service" state with the recovery command; a lock on the tray icon while the network is blocked; a question on Quit while the block is on.
- User name and password: the user name is remembered after a successful sign-in; the VPN password can be remembered in the system store (macOS keychain, Windows Credential Manager) and is read only after the person confirms presence (Touch ID or the password of the Mac, Windows Hello or the account password). It is sent only to the server and under the user name it was saved for, and forgotten when the server refuses it.
- Tray icon: a single click opens the small panel, a double click the main window; "Open the window" is an ordinary button at the top of the panel; new application icon and one tray picture per state.
- Windows installer: closes the running application itself and opens it again after an update (it used to ask and stop); no unreadable characters in the installer window; messages in English and Russian.
- Builds with a preset list of servers: `presets/<name>/default-servers.json` gives an extra EXE for Windows and DMG for macOS; the normal installers are checked not to contain those servers.

## [v1.3.2](docs/releases/v1.3.2.md)

- macOS: the main window no longer comes back empty and white after a long time in the background; clicking the Dock icon opens it.
- Interface: redesigned single-card main window, a panel on the tray / menu-bar icon, English and Russian following the system language.
- Settings: every setting has a plain-language explanation; OpenConnect settings added per server — TCP keepalive, MTU and base MTU, dead-peer detection, compression, IPv6, ToS, queue length, DTLS local port, reported OS, user agent, version, local hostname, SNI, PFS, legacy crypto, GnuTLS priority, DTLS ciphers.
- OpenConnect library updated to the current development state (32 commits after 9.21, including TCP keepalive).
- Troubleshooting buttons moved from the main window to Help → Diagnostics; a gear in the window's top right corner opens the application settings.
- A connection that drops by itself is announced and restored automatically; macOS no longer keeps a stale route to the VPN server after a network change.
- Preconfigured servers: a `default-servers.json` next to the installer.
- Windows: the service's control pipe is limited to the service, administrators and the designated account.
- Cancel acts at once when a server stalls the TLS handshake (it was ignored for up to 40 seconds); the handshake time limit is 20 seconds.
- Connection details show what the server assigned: MTU, link-check interval, keepalive, idle disconnect, routed networks.

## [v1.3.1](docs/releases/v1.3.1.md)

- First run: typing a gateway into Server enables Connect without a saved profile; one Enter no longer opens two setup dialogs.
- macOS: bundled libraries no longer contain build-host paths; OpenSSL and p11-kit look for optional modules only in the root-owned runtime directory.

## [v1.3.0](docs/releases/v1.3.0.md)

- macOS: one build for macOS 14.4 and newer; every bundled library is built from pinned sources instead of package-manager bottles.
- Security: server-provided network parameters are validated before the privileged network script runs (Windows command injection as SYSTEM); the root service no longer trusts CA, PKCS#11 or TLS configuration from a user-writable directory; the network script is pinned by hash.
- Reliability: a saved ON that could not be applied at service start is retried; pinned gateway addresses are refreshed when they stop answering; protection can be re-enabled without dropping the VPN.
- GUI: no stale "connected" state when the service is lost; Quit works without the service; quick connect uses the corrected address.
- Installers: macOS scripts run natively and refuse an unsupported macOS before extraction; Windows OFF/recovery no longer depend on writing the state file.

## [v1.2.2](docs/releases/v1.2.2.md)

- macOS installer recovery with a damaged existing configuration; architecture and minimum macOS preflight.

## [v1.2.1](docs/releases/v1.2.1.md)

- Unified Windows x64 and macOS Apple Silicon release, versioned downloads and EN/RU guides.
- Verified installers, recovery/removal tools, dependency notices and corresponding source inputs.
- Offline release manifest and SHA-256 verification; publishing requires no token files in the project.
- User-confirmed Windows v1.2.0 behavior retained.

## Upstream history

## [v1.6.3](https://gitlab.com/openconnect/openconnect-gui/-/tree/main) (unreleased)
- Limit the auto-generated and user-supplied interface name to the maximum length allowed by libopenconnect (#365, #378)
- Store username and password for GlobalProtect profiles (#390)
- Fix the encoding of strings passed to OpenConnect and GnuTLS functions (#393)
- Update spdlog (1.15.3)
- Windows Installer filename includes OpenConnect version
- Fix Log / Main Window position /size issue (#246)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.6.2...main)


## [v1.6.2](https://gitlab.com/openconnect/openconnect-gui/-/tree/main) (released 2024-06-06)
- Display paths with the OS path separator (#297)
- Code sign the executable (#163)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.6.1...v1.6.2)


## [v1.6.1](https://gitlab.com/openconnect/openconnect-gui/-/tree/main) (released 2024-03-08)
- IPv6 improvements (#353)
- Allow for quick connections to a server; skipping the create new profile forms (#342)
- Print any banners provided by the server in the password prompt (#302)
- Use wintun on windows even when TAP driver is present (#357)
- Allow empty passwords (#288)
- Use consistent encoding in logfile (#277)
- Notify when a new version is available (#359)
- Alternative connection script (vpnc-script) can be specified (#350)
- Fixed issue with certificates on MacOS BigSur (#275)
- Set the window title on Linux systems
- Use sha256 to PIN certificates

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.6.0...v1.6.1)


## [v1.6.0](https://gitlab.com/openconnect/openconnect-gui/-/tree/main) (released 2024-01-24)
- Use wintun for networking instead of the legacy TAP driver
- Disable DTLS prior to connection if instructed to do so (#339)
- Send correct/default OpenConnect's User-Agent string (#245)
- Allow unsetting certificate/key from CertStore (#131)
- VPN protocol selection on quick profile setup dialog
- Don't forget to set all default vpn profile settings on quick connect setup
- Dynamically load VPN protocol list; add GlobalProtect protocol (#158)
- The VPN interface name can be set (#344)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.5.3...v1.6.0)


## [v1.5.3](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.5.3) (2018-03-25)
- Don't lose password in batch mode and keys from storage (resolve #220, #142, #144)
- No disconnection triggered before quit (#202)
- Don't use system wide defined proxy when disabled in profile (#208)
- Unable to use socks5 proxy built by ssh tunneling (#187)
- Invalid routes (#190)
- macOS tray icons improved for dark/light dock panel (#192)

- update Qt(5.10.1), spdlog(0.16.3)
- update (msys2): GnuTLS(3.6.1), p11-kit(0.23.9), stoken(0.92), libproxy(0.4.15), nettle(3.4), lz4(1.8.1.2), libxml2(2.9.7), libidn2(2.0.4)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.5.2...v1.5.3)


## [v1.5.2](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.5.2) (2017-08-07)
- create a tun interface with the correct MTU (#147, #161)
- update GnuTLS (3.5.13), stoken (0.91), spdlog (0.13.0), gmp (6.1.2), nettle(3.3)
- update Qt (5.9.1)
- support for non-english interface names (#145)
- unicode windows home folder name support (#168)
- enable HiDPI (#171)
- v1.4.1 and previous (Win 10 x64) Tunnel UP, but no traffic (#132)
- automatically pick a group if it is the only option (#176)
- How do I specify the user/password and OTP RSA info? (#175)
- Disconnect section needs to undo Custom Routes (#125)
- Clarify the minimum macOS version (#182)
- OpenConnect GUI v1.5.1 compatibility against Windows XP SP3 (#165)
- accept VPN profile name in command line; connect immediately after start

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.5.1...v1.5.2)


## [v1.5.1](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.5.1) (2017-02-11)
- Missing second DNS on info tab
- Don't show Cisco banner in 'batch mode' (resolve #156)
- Use other approach to show log dialog to solve crash on macOS
- new profile dialog layout improved (macOS)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.5.0...v1.5.1)


## [v1.5.0](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.5.0) (2017-01-29)
- better Warning message if there is a Name Mismatch (#135)
- update build scripts to Qt 5.8
- Initial support for experimental Juniper server (#121, #69)
- New simple profile setup&connect dialog
- Simple MacOS installer (#81)
- update to OpenConnect v7.08
- updated gnutls(3.5.5), stoken (0.91), gmp(6.1.1)
- Single instance checking (#99)
- Incorrect message "A previous VPN instance is still running (socket is active)" (#137)
- friendly windows shutdown behaviour (#100)
- Change Traffic Light To Yellow When Disconnecting (#105)
- Re-implemented logging & store log on filesystem (configuration will come in next version) (#111)

Known issues:
- MacOS DMG installer contain extra/redundant files
- MacOS crash on log dialog close

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.4.1...v1.5.0)


## [v1.4.1](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.4.1) (2016-08-28)
- Flushing Route Breaks OpenConnect-GUI (#113)
- building from source code snapshots fixed (i.e. without cloning the repo)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.4.0...v1.4.1)


## [v1.4.0](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.4.0) (2016-08-10)
- updated gnutls(3.4.14), stoken (0.90), gmp(6.1.0), nettle(3.2), p11-kit(0.23.2), zlib (1.2.8), libxml2 (2.9.3)
- updated TAP-windows(9.21.2), Qt(5.6)
- new component based NSIS installer (with optional console client, vcredist/tap drivers)
- couple of changes, fixes and logging improvements in 'vpnc-script.js'
- many small UI changes/improvements/fixes everywhere
- VPN profiles management simplified; remember last selected
- notification area icon allow connect/disconnect and show log as well
- minimize to notification area, minimize instead of close and start minimized settings introduced
- main and log dialogs store their size/position

Known limitations:
- NDIS5 drivers are not bundled in installer (can be installed manually)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.3...v1.4.0)


## [v1.3](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.3) (2015-05-15)
- Properly notify the server of the VPN session shutdown (#39)

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.2...v1.3)


## [v1.2](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.2) (2015-04-07)
- Corrected execution of the vpnc-script (#38)
- Corrected issue with SPNEGO auth

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v1.1...v1.2)


## [v1.1](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.1) (2015-03-20)
- Corrected issue with the negotiation of DTLS 0.9

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare//v1.0...v1.1)


## [v1.0](https://gitlab.com/openconnect/openconnect-gui/-/tags/v1.0) (2015-03-19)
- Corrected issue with certain popup dialogs freezing the UI.
- Corrected import of PKCS #12 files.
- Added tray icon in UI.
- updated to libopenconnect 7.06.
- updated to latest prerelease of nettle and GnuTLS 3.4.0.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.9...v1.0)


## [v0.9](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.9) (2014-11-28)
- Print the ciphersuite information.
- Updated to libopenconnect 7.00.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/0.8...v0.9)


## [v0.8](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.8) (2014-11-21)
- Fixes issue with Proxy (patch by schenkos)
- Saved passwords are protected using CryptProtect()
- Added support for loading certificates from the
  windows certificate store.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.7...v0.8)


## [v0.7](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.7) (2014-10-27)
- Fixed Download/Upload statistics report.
- Fixes in vpnc-script-win.js for windows XP.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.6...v0.7)


## [v0.6](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.6) (2014-10-13)
- Fixes interface issue when a DTLS connection fails.
- Added option to disable UDP/DTLS and use only TCP/TLS.
- When password authentication fails in batch mode retry
  by disabling batch mode.
- Updated the bundled libopenconnect.
- Added experimental support for stoken.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.5...v0.6)


## [v0.5](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.5) (2014-10-01)
- Enabled CA certificate verification, when the CA certificate is
  provided.
- Corrected issue with saving the CA certificate as server certificate.
- Ship vcredist_x86.exe instead of the needed DLLs
- Added ability to view a certificate when connecting to a new
  server.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.4...v0.5)


## [v0.4](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.4) (2014-09-16)
- Fixes reading the saved password in batch mode
- Fixes issue with missing DLLs in some systems
- Updated vpnc-script-win.js

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.3...v0.4)


## [v0.3](https://gitlab.com/openconnect/openconnect-gui/-/tags/v0.3) (2014-09-09)
- Fixes issue in group selection box
- Fixes issue in edit dialog not restoring the selection in main
  window's drop down menu.

[Full Changelog](https://gitlab.com/openconnect/openconnect-gui/-/compare/v0.2...v0.3)
