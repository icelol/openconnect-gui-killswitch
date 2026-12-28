# macOS network service and kill switch

See [README.md](../README.md) or [README.ru.md](../README.ru.md) for installation and use.

## Ownership and control

The GUI runs as the logged-in desktop user. A persistent root LaunchDaemon owns
libOpenConnect, the bundled network script, tunnel setup and PF rules. A Unix
socket takes requests from the person whose desktop is on the screen and from root
([several accounts](#several-accounts-on-one-mac)); both sides verify each other's
UID with `getpeereid`.

The root-owned service configuration, `service.json`, says who controls the service
and from which account it was installed. Gateways and protocols are selected from local user profiles. The service validates
HTTPS URLs, port ranges and the protocol list reported by libOpenConnect. URLs
with embedded credentials, query strings or fragments are rejected. Arbitrary
commands, script paths, client-certificate files, proxies and saved passwords are
not accepted through IPC.

Credentials are requested through a bounded challenge/response exchange. Responses
belong to the requesting client and session challenge. The service does not write
VPN passwords to files, logs or process arguments. Closing the GUI during an
unfinished authentication cancels that authentication; closing an already
connected GUI leaves the service session alive.

## Several accounts on one Mac

Every person who is signed in at the Mac controls the program: the one whose desktop
is on the screen now, from programs that run at that desktop. Whoever has switched to
another account does not. Neither does a program that runs outside the desktop under
the name of the person at the screen: in a login over the network (SSH), or as a job
the system starts (`cron`). An administrator does with `sudo`, from anywhere. The
guest account is not a person of this Mac and controls nothing.

This is about where a program runs, not a wall inside one account: whatever an account
starts at its own desktop is listened to, and macOS lets an account do that from a
login over the network as well.

- Every account has its own list of servers and its own remembered passwords. The
  servers the administrator has prepared appear in every account at its first start,
  and the application starts at sign-in in every one of them.
- There is one VPN and one block, for the whole Mac. Another person sees "VPN connected
  from another account" and can disconnect it. The login and the password are asked for
  only in the account that connects.
- Whoever signs out or switches to another account leaves the VPN running, as when the
  window is closed. A login that was not finished is cancelled.

An administrator can go back to one account:

```sh
sudo "/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app/Contents/MacOS/OpenConnect-GUI-KillSwitch" --service-users installer
```

Then only the account the program was installed from controls it, wherever it is
signed in, and root. `--service-users everyone` lets everybody in again; without a
word after it the command says how it is now. A change starts the service again: a
VPN that was connected ends, the block stays. An update keeps the choice, a complete
removal does not. If the program was installed while nobody was signed in, run the
command while the person is at the Mac: it takes that account.

The socket can be opened by every local program (mode 0666) in the first case and by
the one account in the second (0600). Who may command is decided by the service, at
every message, by the UID of the other end and `SCDynamicStoreCopyConsoleUser`. In the
first case it also asks, once for a connection, in which login session the program at
the other end runs (`LOCAL_PEERTOKEN`, `SessionGetInfo`): the session has to have the
graphics and must not be made for a connection over the network. A caller that has
gone before it could be asked about is refused. Only if macOS does not know the
question at all, the account decides alone, and the log of the service says so once.
The log also says, once, when a program of the account at the screen was not listened
to for one of these reasons.

## Independent blocking

A fresh installation starts with blocking off. The user can enable protection even
without a profile; an empty profile installs a block with no gateway exception.
An explicit switch-off removes only this application's rules and releases its
own saved PF enable reference. Disconnect, connection failure, closing the GUI and
service restarts preserve an enabled protection policy.

An unsuccessful restoration keeps the authenticated control socket available
with an unverified/error status. It must never cause a launchd restart loop that
prevents OFF. The GUI has a separate explicit OFF button, usable with an unchecked
toggle or invalid/absent profile. `--service-disable` waits for the confirmed OFF
snapshot; `--service-ready` checks authenticated control availability separately
from the stricter `--service-status` firewall-health check.

Connect is a separate operation. A queued or repeated click must not create an
additional session. A profile may use any validated gateway and any protocol
available in the shipped libOpenConnect. Changing gateways atomically replaces
the allowlist while retaining the general block. An active VPN must be disconnected
before another session is established.

## Firewall policy

The GUI polls authenticated status every two seconds. A missing heartbeat is
reported after six seconds and the socket reconnects without replaying mutations.
Version, PID, uptime, connection phase and elapsed phase time are separate from
the confirmed PF state. Errors are inline so OFF and Cancel remain accessible.
`--service-diagnostics` and the diagnostics button read bounded root rules, Apple
child anchors and interface flags locally. They do not expose the enable reference,
recovery journal or credentials and do not upload reports. Queries run outside
the service control thread. Reports can contain local network policy.

**Make a report…** (settings, diagnostics, next to an error in the main window) puts one
file for support on the desktop; [what is in it and what is not](windows.md#report-for-support).
The first time macOS asks for access to the desktop; after a "no" the application asks where
to save the file. The logs of the service are `/var/log/openconnect-network-service-error.log`
and `/var/log/openconnect-network-service.log` (what the network script prints). The
command `service-log` of the service gives their end, at most 1 MB for both; when the service
does not answer the application reads them itself, since on macOS everybody may.

With the field `logs` in `office.json` the service sends the first of these files to a
server of the company: through the VPN tunnel only, a minute after it is connected and
then every two hours. For that it keeps one file of at most 64 KB,
`/Library/Application Support/OpenConnect-GUI-KillSwitch/log-upload.json`.
[What is sent and what the server answers](office-mode.md#the-log-of-the-service-on-a-server-of-the-company).

Connection deadlines are 30 seconds for server contact without the block and 18
seconds per pinned gateway address under it, 90 after an authentication
form is submitted, and 60 for tunnel setup. Each user prompt allows 120 seconds.
A timeout does not confirm password acceptance or rejection. Cancellation leaves
service control available while the library finishes connection cleanup.

Non-quick root filters before the standard Apple hook and rules after it are
compatible: the owned anchor's final quick block decides every remaining packet.
Prior unknown anchors or quick bypasses remain rejected. OFF is confirmed by
reading back the owned anchor as empty, including after a rejected ON operation.

The application owns `com.apple/000.openconnect-gui-killswitch` and never disables
PF globally. Existing system and other-client rules are inspected; incompatible
quick bypasses are reported rather than silently replacing another product's policy.

The base policy allows loopback, DHCP and IPv6 NDP, root-owned packets to selected
VPN IPs/ports and packets on the exact tunnel interface with its assigned addresses.
It ends in a general block. There is no general LAN, mDNS or arbitrary-utun allowance;
a single network can be [allowed by a person](#printers-and-other-devices-at-home).
Only the exact negotiated outer UDP ports are added when reported by OpenConnect.

Existing PF states are evaluated against the policy. The state decoder checks the
platform ABI and removes incompatible tuples using their interface, direction,
addresses, protocol and ports. It does not perform a global PF state flush.

### IKEv2

A program of its own, `ocgui-ikev2`, speaks IKEv2 with the server ([design](ikev2-design.md)); the service starts it. For
the time of such a session UDP 500 and 4500 are open to the addresses of the server, for
processes of root only (rules labelled `ocgui_ks_ike`). The saved rules do not contain that
permit. The program sets the routes and the DNS of its tunnel by itself; `vpnc-script` takes no
part in it.

### The mode "Outside the office"

In the office the mode ["Outside the office"](office-mode.md#blocking-outside-the-office)
adds rules for the connection of the office to the same anchor. They name the interface
**and** the own address or the range of the office, so in a network with other addresses
they do not match, also while the service is not running. One `pfctl` load replaces the
block and its exceptions together: there is no moment without the block. Only root
reaches the servers by which the office is recognised.

### Printers and other devices at home

For a network [allowed by a person](local-network.md#printers-and-other-devices-at-home) the
anchor holds rules labelled `ocgui_ks_local`. They name the interface, the own address and
the subnet; the router and the ports 53 and 853 are closed ahead of them. Connections from
this computer keep state, and the only rules for incoming packets are for answers to a
search for devices. When the network changes the service removes the rules and the states of
these connections. If the service has died they stay until it runs again, but match only a
subnet with the same addresses. After a start of the service or the computer they appear
only when the service has recognised the router again. The service loads none of them for a
network whose addresses overlap the `networks` of `office.json`, nor, while the tunnel is
up, for one that overlaps a network the VPN server routes into it
([why](local-network.md#addresses-of-the-company-stay-closed)); the rules themselves do not
know these ranges.

## Endpoint DNS bootstrap

Enabling the block for a gateway given by name resolves that name first, while
the network is still open, through the ordinary system resolver with a hard time
limit. Without an address the block is not installed at all: the command fails
with `gateway-unresolved-not-enabled` and the saved intent is OFF, also when an
earlier ON was saved but never became active. A Connect that was waiting for
that command is refused with the same error instead of starting without the
block. Enabling during a running session pins the address that session is
connected to and asks no DNS. No state from before the block is kept, the
session's own included: nothing proves that such a state belongs to the root
service, and PF holds none for it on a stock system anyway. The service tells
the session to reconnect at once (`OC_CMD_PAUSE`; the library reconnects with
its cookie, no new login), and that new connection matches the root-only
gateway rule.

An enable whose rules were not loaded is rolled back completely: the object,
the journal, the saved intent and the PF reference taken by that call. pfctl's
exit code alone does not decide this; after a failed or timed-out load the
anchor is read back. Rules present: the enable continues. Anchor empty: not
enabled. Anchor unreadable: the journal and the saved ON stay, and the next
Connect or enable loads the rules again.

A new gateway may need DNS while the base block is already enabled. The root
service reads resolver addresses from macOS, adds temporary root-only UDP/TCP 53
rules to those addresses and requests only the selected hostname's A/AAAA records.
The client is a small UDP one inside the service: every listed server (up to 8)
is asked at once, questions are repeated at about 0.7 and 1.5 s, the whole lookup
ends after about 3 s and leaves no socket or thread behind. Only NOERROR and
NXDOMAIN settle a question; SERVFAIL, REFUSED and the like leave it open for
the next repeat. One complete negative answer ends the lookup early, but never
before 1.2 s, so that the repeated question can still be answered by another
server. Replies are accepted
only from the queried server and port with the right id and question; loopback,
multicast, unspecified and link-local answers are dropped. No fixed external
resolver is configured. A lookup without an answer keeps the block, sets the
persistent status notice `gateway-unresolved` and fails the Connect immediately
with `gateway-unresolved-blocked`; each later Connect asks again.

When the block already pins the addresses of one gateway and a Connect or an
enable names another, the new name is looked up on top of the present policy:
the temporary DNS rules are added to the rules of the old gateway. The policy,
the rules and `boot.json` are replaced only after an answer with at least one
address; the old gateway's exception then goes in the same load that brings the
new one, and states are pruned as usual. Without an answer everything stays as
it was: the old addresses are pinned, verification passes, no notice is set,
and the call fails with `gateway-unresolved-blocked` and the requested name in
the error text. The exceptions of two gateways are never loaded together. A
literal IP address and a gateway whose address is already known replace the
policy at once, without a lookup.

When pfctl reports a failure while loading the temporary rules (including its
time limit, when the kernel has already taken them), the service reloads the
base rules and prunes states before it reports the error. An enable or a
Connect on a block that has no pinned address for its gateway yet, and whose
anchor does not match the expected rules, loads the rules again instead of only
reporting the difference. When the block already pins addresses for the
gateway the call names, or the block and the call both have no gateway, the
call only reports the difference; the rules are loaded again when a Connect
attempt ends, or after OFF and ON.

Pinned addresses are tried one per attempt. An address that fails before the
login form moves to the end of the list, one that reaches the form moves to the
head; the order is stored in the state journal and in `boot.json`. The rules
list the addresses sorted, so reordering never reloads them.

The temporary rules are not stored in the recovery journal. They are removed on
success, failure, cancellation or lookup exceptions. Their states are then pruned
under the normal policy before the gateway IP allowlist is installed. A restarted
service rebuilds its policy from persistent intent and clears temporary exceptions.
Secondary gateway names and ports requested by libOpenConnect during negotiation
are resolved and pinned as bounded session endpoints. TLS hostname validation stays
enabled. These endpoint exceptions are removed when the session ends or the service
restarts, rather than becoming permanent gateway permissions.
Normal application traffic remains blocked throughout. A local DNS proxy that
cannot reach its upstream while blocked may prevent resolution; numeric gateway
addresses or previously pinned addresses can still be used.

Outside the office the service takes the same temporary way to learn the address of the
test page of macOS and notice the
[sign-in page of a Wi-Fi network](office-mode.md#the-sign-in-page-of-a-wi-fi-network). For
the time of the question the rules get at most two more lines labelled `ocgui_ks_check`:
TCP to these addresses, port 80, for root only. After an answer, a cancellation or a
failure the rules of before are loaded again and the states of these connections removed.

## Installed paths

- `/Applications/OpenConnect-GUI-KillSwitch.app`: user GUI.
- `/Library/PrivilegedHelperTools/OpenConnect-KillSwitch/Runtime.app`: protected runtime.
- `/Library/LaunchDaemons/net.openconnect-vpn.killswitch.service.plist`: root service.
- `/Library/LaunchAgents/net.openconnect-vpn.killswitch.gui.plist`: login item of every account.
- `/Library/Application Support/OpenConnect-GUI-KillSwitch`: configuration and recovery.
- `/var/run/openconnect-gui-killswitch`: protected local socket and recovery state.
- `~/Library/Logs/OpenConnect-GUI-KillSwitch`: user GUI logs, the present one and two
  before it, up to 1 MB each.
- `/var/log/openconnect-network-service-error.log`: the log of the service, the present one
  and one before it (`.previous`), a little over 1 MB each. Earlier logs older than 30 days
  are deleted by themselves.
- `/var/log/openconnect-network-service.log`: what the network script prints, up to 1 MB; of
  a longer one the last 512 KB stay.
- `/var/log/openconnect-killswitch-boot.log` and `…-boot-error.log`: the start of the block
  when the system starts, up to 256 KB each; of a longer one the last 128 KB stay.

None of these files grows without end; all files of the program and their limits are in
[the table](disk-usage.md#files-on-macos).

The package can be installed while nobody is signed in: the application starts at the
next sign-in. Before 1.7 the login item was a file in the home folder of whoever had
installed the program; the installation removes it there.

A login agent opens the normal-user GUI. The daemon's bundle identity is kept stable
for upgrades of older builds. Installation checks utun allocation, protected storage,
read-only PF ABI inspection and actual service readiness before reporting success.
It migrates older root GUI preferences locally without putting them in the package.
No actual profiles, endpoints or credentials are distributed.

### Builds with preset settings

Two files can be placed next to the package. `default-servers.json` is the default
list of servers for the users of that Mac. `office.json` describes the office
network for the mode ["Outside the office"](office-mode.md#blocking-outside-the-office).
So that no file has to be placed there, the build can put them inside the package:
every folder `presets/<name>/` holding one of them or both gives one file,
`OpenConnect-GUI-KillSwitch-arm64-v<version>-<name>.dmg`. The disk image holds
the package `OpenConnect-GUI-KillSwitch-Setup-arm64-v<version>-<name>.pkg`; it
is not left in `dist/` as a separate file. Such a package differs from the
normal one only by these files among its scripts; `postinstall` installs them into
`/Library/Application Support/OpenConnect-GUI-KillSwitch/`. If a file of its own
lies next to the package, that one is used. A package alone, without a disk image,
is built by `sh scripts/build-macos-installer.sh <application.app> <name>`.

`office.json` is installed by the program itself, with `--office-policy-install`: it
checks the file and does not replace an installed one whose `version` is not lower. A
refused file does not stop the installation, the reason is in the install log; if the
file next to the package was no good, the one inside is installed. A copy stays next to it
as `office.default.json`: the file can be changed
[in the application settings](office-mode.md#in-the-application-settings) and put back. The
window itself gets no rights: the system asks for the password (`osascript`), and the
command is run by the copy of the program in `/Library/PrivilegedHelperTools`, which only
root can change.

The formats are those of [default-servers.example.json](default-servers.example.json)
(a name, an address and connection settings, no user name and no password) and of
[office.example.json](office.example.json). The build stops if the client itself would
not accept a file. Nothing from `presets/` gets into the normal PKG and DMG: the build
looks for its addresses and keys in the staged files and stops on a match. Without a
`presets/` folder only the normal PKG and DMG are built. `scripts/preset-builds.py`
reads the files and makes the checks.

## Updates

The package's restore step runs `--boot-guard --installer`. A saved ON that has
no gateway address and is not loaded in the anchor at that moment is recorded
as OFF and reported as `OPENCONNECT_KILLSWITCH_LEFT_OFF` in the install log; a
loaded block, or a saved ON with addresses, is restored exactly as at boot. The
service opens its control socket before it restores a saved block and exits
without touching the firewall when the socket cannot be opened. The normal package
leaves an installed `default-servers.json` and `office.json` alone.

## Recovery and removal

Use the installer removal option or `scripts/clean-macos-all.sh` to remove the
application's installed components and profiles. `--dry-run` prints scope without
changing files, jobs or rules. The cleaner identifies its development app copies
by exact bundle identifiers before moving them to the current user's Trash.
It retains source files, installers, shared libraries, unrelated VPNs and PF rules.

`scripts/recover-killswitch.sh` removes this client's rules, persists OFF and
restarts the service, keeping the application and profiles. A saved PF reference
that is already absent is treated as an idempotent cleanup result; other failures
retain recovery information and are reported. Nothing uses a global `pfctl -d`. In the
mode ["Outside the office"](office-mode.md#how-to-switch-it-off-for-good) recovery opens
the network for 24 hours, then the mode comes back.

## Validation and limits

Automated tests use injected PF/VPN sessions and a real non-mutating PF parser.
They cover state selection, first connection, duplicate commands, cancellation,
protocol and URL validation, endpoint switching and bounded DNS exception cleanup.
Packaging audits inspect actual PKG/DMG contents, signatures, dependencies and the
minimum OS required by every bundled Mach-O file.

A local build does not prove end-to-end compatibility with every vendor server.
Real VPN authentication, reconnection, sleep/wake, network changes and boot must
be checked on the target Mac. SAML browser login, arbitrary proxy configurations,
custom CA/client-certificate files and a separate switch-off password are outside
the current privileged-service implementation.

A future switch-off password should be enforced by the service, not a GUI checkbox.
Possible policies include macOS LocalAuthentication/admin authorization or an
administrator-managed root policy. Credentials or password hashes must not be
embedded in the app bundle. No separate password is enabled in this release.
