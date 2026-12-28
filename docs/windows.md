# Windows installation and recovery

[По-русски](windows.ru.md) · [Architecture](windows-architecture.md)

The x64 installer includes the GUI, libOpenConnect, the IKEv2 engine (strongSwan), public
TLS roots and Wintun.
You do not need MSYS2, Python, Homebrew or a separate OpenConnect installation on
the destination computer. The application supports IKEv2 and the OpenConnect protocols; it does
not import OpenVPN `.ovpn` or WireGuard profiles.

1. Download the Windows x64 setup EXE from the project's Releases page.
2. Run it and approve the Windows administrator prompt. If Smart App Control is turned on
   in Windows 11, the system does not run the installer: it is not signed with a
   publisher certificate, and that feature has no exception for a single program. There is no need to
   close an open client window: setup closes it and opens it again after the
   update. The block and its saved state are not changed by that. The protected
   service is installed in Program Files and starts with Windows. Setup offers
   **Start at sign-in** and **Desktop shortcut** as separate options, both chosen
   at first. An update does not bring back a login item you switched off or a
   shortcut you deleted.
3. Add the address of your server. The connection type **Automatic** is for IKEv2
   (strongSwan), ocserv and Cisco AnyConnect; choose the type of other equipment by
   its name. Username/password input is requested during connection.
4. Use **Блокировать интернет без VPN** to block Internet and LAN access outside
   this client's VPN. **Connect** and **Disconnect** remain separate controls. The
   printer at home can be [allowed](local-network.md#printers-and-other-devices-at-home).
5. Turn the switch off explicitly to restore ordinary access. Closing the GUI,
   disconnecting the VPN, or stopping the service does not mean OFF.

After you sign in to Windows the client starts as an icon next to the clock, without
a window. To have the window open then as well, turn off **Only the icon at
sign-in** in the application settings. When you open the client yourself, from a
shortcut or the Start menu, the window always opens, even if the client is
already running as an icon.

A fresh installation starts with protection OFF. Updating preserves the selected
ON/OFF setting and ends the old VPN session; connect again after updating. The
GUI shows the service's confirmed state, version, response latency and VPN phase.
The diagnostics button reads local service/filter state without uploading it.

The installer is unsigned. No publisher certificate is bundled. This build targets
Windows x64; Windows ARM64 and 32-bit editions are not packaged.

## Report for support

**Make a report…** — in the application settings ("General"), in "Help → Diagnostics"
and next to an error in the main window — puts one file on the desktop,
`OpenConnect-report-<date-time>.zip`, and opens the folder with it. No administrator
rights are needed: the service gives away the end of its own log. Nothing is sent by
itself.

| File | What is in it |
| --- | --- |
| `summary.txt` | version, system, rights of the account, mode, place, block, VPN, devices at home, the last errors, and what the report lacks |
| `window.log`, `window-before.log` | the log of the window, the last 1 MB of each file |
| `service.log` | the log of the service, the last 1 MB together with the file before it |
| `service-status.json`, `service-diagnostics.json` | what the service says about itself now |
| `office-journal.txt`, `office.json`, `office.default.json` | the journal and the settings of the mode "Outside the office", where there is one; the last file is the one the installer brought |
| `installer.log` | the log of the installation; on macOS only the lines about this application |
| `network.txt` | the adapters, addresses, routes and DNS servers of this computer |

There are no passwords, answers to login questions, keys or personal certificates in it.
The VPN user name and the name of the account are replaced by `<user>`, the name of the
computer by `<computer>`: on macOS each of the three names a Mac has, and in
`installer.log` also the names it had earlier. Addresses of servers and networks, names of internal servers
and the times when the computer was in the office stay: do not publish a report. When
the service does not answer, the report is made without what it knows, and says so.

## OFF and recovery

Use the switch in the main window or in the tray panel; **Remove the block**
appears under it if the switch could not do its job. Whoever is signed in at the
computer can request OFF without another administrator password while the
service is available.

From PowerShell, through the service:

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --service-disable 2>&1 | Out-Host
$LASTEXITCODE
```

If the service cannot answer, open PowerShell **as administrator** and run:

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --recover-killswitch 2>&1 | Out-Host
$LASTEXITCODE
```

Exit code 0 means that the block is gone. Without `| Out-Host` PowerShell does not
wait for the program and shows neither its answer nor the code.

Recovery stops this service, removes this project's WFP filters and starts the
service again with OFF saved. It preserves application profiles and other
applications' firewall policies. It does not globally reset Windows Firewall. In the
mode ["Outside the office"](office-mode.md#how-to-switch-it-off-for-good) both commands
remove the block for 24 hours, then the mode comes back.

### Several accounts on one computer

Every person who is signed in at the computer or over remote desktop controls the program:
local accounts, those of a domain and of Entra ID. The guest, services and logons over the
network do not.

- Every account has its own list of servers and its own remembered passwords. The servers the
  administrator has prepared appear in every account at its first start, and the icon next to
  the clock is there after every sign-in.
- There is one VPN and one block, for the whole computer. Another person sees "VPN connected
  from another account" and can disconnect it. The login and the password are asked for only in
  the account that connects.
- Whoever signs out or switches to another account leaves the VPN running.

An administrator can go back to one account, in PowerShell **as administrator**:

```powershell
& "$env:ProgramFiles\OpenConnect-GUI-KillSwitch\openconnect-gui.exe" --service-users installer 2>&1 | Out-Host
$LASTEXITCODE
```

Then only the account the program was installed from controls it, and administrators.
`--service-users everyone` lets everybody in again; without a word after it the command says how
it is now. A change starts the service again: a VPN that was connected ends, the block stays. An
update keeps the choice, an installation from scratch does not. If the program was installed
while nobody was signed in (Intune, group policy), run the command while the person is at the
computer: it takes that account.

### Running the installer again

Where the program is installed already the installer asks what to do:

- **Update.** The servers, the settings and the block stay.
- **Install from scratch.** The program goes first, with the settings of the service and with
  the servers, the remembered passwords and the log of the person signed in; then the new one
  is installed. The block is lifted and has to be turned on again.
- **Remove the program.** Opens the ordinary removal. A box in it decides whether the servers
  and remembered passwords go as well; without it they stay for the next installation.

A silent installation, `/S`, updates as before. `/S /CLEAN` installs from scratch. To remove the
program silently with the data of the person: `Uninstall.exe /S /USERDATA`. The data of other
accounts always stay, and all of them if nobody sits at the computer.

### Removal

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
the desktop, without administrator rights; after a silent update (`/S`) only the
icon next to the clock comes back. If setup was started under another
administrator account, the window is not opened: open it from the Start menu.

Output of system commands (`icacls`, service installation) goes to
`installer.log` in the program folder. The setup window shows only its own
lines, in the language of the system: English or Russian.

**Logs do not grow without end.** The service writes to `service.log` in
`C:\ProgramData\OpenConnect-GUI-KillSwitch`, begins a new one after 1 MB and keeps one before
it (`service.log.previous`). The window keeps two earlier logs of 1 MB. `installer.log` begins
anew after 512 KB. Earlier logs older than 30 days are deleted by themselves. Of the log of the
network script (`tmp\vpnc.log` in the same folder) the last 128 KB stay once it is over 256 KB.
All files of the program and their limits are in [the table](disk-usage.md#files-on-windows).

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

### Builds with preset settings

Two files can be placed next to the installer: `default-servers.json`, the list of
servers for all users of the computer, and `office.json`, which describes the office
network for the mode ["Outside the office"](office-mode.md#blocking-outside-the-office).
So that no file has to be placed there, the build can put them inside: every folder
`presets/<name>/` holding one of them or both gives one more installer,
`OpenConnect-GUI-KillSwitch-Setup-windows-x64-v<version>-<name>.exe`. If a file of
its own does lie next to the installer, that one is used.

- The formats are those of [default-servers.example.json](default-servers.example.json)
  (a name, an address and connection settings, no user name and no password) and of
  [office.example.json](office.example.json).
- `office.json` is installed by the program itself, with `--office-policy-install`: it
  checks the file and does not replace an installed one whose `version` is not lower.
  A refused file does not stop the installation, the reason is in `installer.log`; if
  the file next to the installer was no good, the one inside is installed. A copy stays
  next to it as `office.default.json`: the file can be changed
  [in the application settings](office-mode.md#in-the-application-settings) and put back.
- If the preset has no `office.json`, its installer keeps room for one. It can be written
  into the finished EXE on any computer with Python, without a build:
  `python3 scripts/preset-builds.py fill-office Setup.exe office.json Setup-ready.exe`. So the
  addresses of the office need not be known where the program is built, and a new file
  needs no new build. The installer passes over the room while it is empty. Keep the
  EXE as it was built: a filled one cannot be filled again.
- The folder name is lower-case letters, digits and hyphens.
- The build stops if the client itself would not accept a file.
- Nothing from `presets/` gets into the normal installer: the build looks for its
  addresses and keys in the staged files and stops on a match.
- Without a `presets/` folder only the normal installer is built. An update with it
  leaves installed files alone.

`scripts/preset-builds.py` reads the files and makes the checks. The macOS disk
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

