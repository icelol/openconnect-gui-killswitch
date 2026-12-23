# Windows installation and recovery

[По-русски](windows.ru.md) · [Architecture](windows-architecture.md)

The x64 installer includes the GUI, libOpenConnect, public TLS roots and Wintun.
You do not need MSYS2, Python, Homebrew or a separate OpenConnect installation on
the destination computer. The application supports OpenConnect protocols; it does
not import OpenVPN `.ovpn` or WireGuard profiles.

1. Download the Windows x64 setup EXE from the project's Releases page.
2. Run it and approve the Windows administrator prompt. If Smart App Control is turned on
   in Windows 11, the system does not run the installer: it is not signed with a
   publisher certificate, and that feature has no exception for a single program. There is no need to
   close an open client window: setup closes it and opens it again after the
   update. The block and its saved state are not changed by that. The protected
   service is installed in Program Files and starts with Windows. Opening the
   GUI at login is a separate installer option.
3. Add your own gateway and select its matching protocol. For Cisco AnyConnect or
   ocserv choose **Cisco AnyConnect or OpenConnect**. Username/password input is
   requested during connection.
4. Use **Блокировать интернет без VPN** to block Internet and LAN access outside
   this client's VPN. **Connect** and **Disconnect** remain separate controls.
5. Turn the switch off explicitly to restore ordinary access. Closing the GUI,
   disconnecting the VPN, or stopping the service does not mean OFF.

A fresh installation starts with protection OFF. Updating preserves the selected
ON/OFF setting and ends the old VPN session; connect again after updating. The
GUI shows the service's confirmed state, version, response latency and VPN phase.
The diagnostics button reads local service/filter state without uploading it.

The installer is unsigned. No publisher certificate is bundled. This build targets
Windows x64; Windows ARM64 and 32-bit editions are not packaged.

## OFF and recovery

Use the switch in the main window or in the tray panel; **Remove the block**
appears under it if the switch could not do its job. The selected
desktop account can request OFF without another administrator password while the
service is available.

From PowerShell, through the service:

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --service-disable
```

If the service cannot answer, open PowerShell **as administrator** and run:

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --recover-killswitch
```

Recovery stops this service, removes this project's WFP filters and starts the
service again with OFF saved. It preserves application profiles and other
applications' firewall policies. It does not globally reset Windows Firewall.

Remove the application using Windows **Installed apps**, or the **Remove** entry
in its Start menu folder. Removal confirms that its own filtering is cleared
before deleting the runtime and protected service state. An open client window
is closed by the removal itself. If it cannot be closed, removal stops before
changing the service or its protection.

How setup closes the window: a small program, `close-interface.exe`, asks the
running client to leave, waits up to 10 seconds and ends what has not left. It
acts only on the `openconnect-gui.exe` in its own folder and never on the
service. A client of version 1.4 or later leaves by itself: no question about
the block, no Disconnect command and no change to the block. A client older than
1.4 is ended at once. After an update the window is opened again for the user of
the desktop, without administrator rights. If setup was started under another
administrator account, the window is not opened: open it from the Start menu.

Output of system commands (`icacls`, service installation) goes to
`installer.log` in the program folder. The setup window shows only its own
lines, in the language of the system: English or Russian.

## Build

Use an MSYS2 **UCRT64** shell on Windows with the packages listed in
`.github/workflows/windows.yml`, then run:

```sh
sh scripts/build-windows.sh
```

The script verifies and builds the pinned OpenConnect source, compiles the GUI and
service, runs DNS parser tests, stages native dependencies and their license
notices, checks PE architecture and the non-elevating GUI manifest, and creates an
NSIS setup EXE with SHA-256 files. The corresponding modified LGPL source is
distributed alongside the installer. `DEPENDENCIES.json` records package versions
and the hashes of bundled native files.

### Builds with a preset list of servers

Every folder `presets/<name>/` holding a `default-servers.json` gives one more
installer: `OpenConnect-GUI-KillSwitch-Setup-windows-x64-v<version>-<name>.exe`.
It installs the same files plus that list of servers, so no file has to be put
next to the installer. If a `default-servers.json` does lie next to the
installer, that one is used.

- The list has the format of [default-servers.example.json](default-servers.example.json):
  a name, an address and connection settings. The format has no user name and
  no password.
- The folder name is lower-case letters, digits and hyphens.
- The build stops if the client itself would not accept the list.
- No address from `presets/` gets into the normal installer: the build checks
  the staged files and stops on a match.
- Without a `presets/` folder only the normal installer is built.

`scripts/preset-builds.py` reads the lists and makes the checks. The macOS disk
image (DMG) named `…-<name>` is built the same way; its package is inside it.

`tests/windows_smoke.py` is reserved for a **disposable Windows GitHub Actions
runner**. It deliberately changes that runner's network policy and refuses to run
on a normal endpoint. It exercises the installed EXE, authenticated service status,
invalid IPC, existing/new traffic, ON/OFF, an actual local TLS/CSTP/Wintun packet
path, restart, upgrade and removal with an open client window, recovery, and the
installers built with a preset. Its generated test CA exists only in
the runner's installed copy and is removed after the test; it is never shipped.

The hosted Windows Server 2022 check does not replace endpoint QA on Windows 10/11:
test your real gateway, DTLS/UDP, sleep/wake, switching Wi-Fi/Ethernet, reboot and
coexistence with endpoint security software before deployment. IPv6 Internet
testing is reported as unavailable if the hosted runner lacks an IPv6 baseline.

