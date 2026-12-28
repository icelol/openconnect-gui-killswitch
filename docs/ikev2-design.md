# How IKEv2 works in this program

One VPN server can offer OpenConnect and IPsec IKEv2 at the same address. This document describes the IKEv2 side. The
commands and events of the engine and its source files are listed in [`src/ikev2/README.md`](../src/ikev2/README.md).

## Processes and rights

```
window ── network service ── session ─┬─ OpenConnect: libopenconnect, inside the service
 (user)   (LocalSystem / root)        └─ IKEv2: Ikev2Session ── process ocgui-ikev2
                  │                                 stdin:  settings, password, commands
                  └─ kill switch                    stdout: events, one JSON object a line
```

The engine, `ocgui-ikev2`, is strongSwan 6.2.0: `libcharon` for IKE and `libipsec` for ESP in user space. The tunnel
interface is Wintun on Windows and utun on macOS. The parts of strongSwan that would touch the system (`kernel-net`,
`kernel-ipsec`) are replaced by code in `src/ikev2`.

It is a process of its own and not a library inside the service because:

- `libcharon` keeps its state in globals and is made for one instance in a process;
- an error while parsing packets from the network does not take down the service that controls the kill switch;
- on Windows the kill switch can open the IKE ports for this one file;
- OpenSSL, which the engine uses, and GnuTLS, which OpenConnect uses, stay apart.

The window has no special rights and never talks to the engine. The service starts the engine with its own rights
(LocalSystem or root), a minimal environment and no inherited settings. The engine creates the interface and sets its
address, routes and DNS itself; the service alone changes the firewall.

The login name and the password go through standard input, not through arguments, which other processes can read. The
end of the input means `stop`, so an engine without its service ends by itself. One that says nothing for 10 seconds
after its start is ended by the service.

The system's own IKEv2 clients are not used: the kill switch would have to be opened for components of the system, and
there would be two implementations to support.

## Finding the server

The engine sends a small IKE message with the unknown version 3.0 to ports 4500 and 500 of every IPv4 address of the
server. The server answers that it does not know this version, and no login begins. The answer is optional: without
one the first address is called on port 4500.

The engine binds its sockets to the interface that leads to the server (`IP_UNICAST_IF`, `IP_BOUND_IF`). So no route
to the server is needed, the address of the server may lie inside a network that goes through the VPN, and nothing of
this is left in the routing table afterwards. The system chooses the source ports; 500 and 4500 may be its own.

## Authentication

1. The server proves the key of its certificate. The certificate has to lead to a trusted authority: the
   `ca-bundle.crt` of the program and, on Windows, the "Trusted Root Certification Authorities" store of the computer.
2. The certificate has to be issued for the address in the profile, or for the name in the setting `ikev2Name`. `*`
   stands for exactly one label. The common name counts only when the certificate has no DNS names.
3. Only then is the password asked for and used: EAP with a login and a password, in practice EAP-MSCHAPv2.

If the person takes longer than 20 seconds to type, the engine hangs up before the server does and begins again when
the password is there. After a refusal both are asked for again, three attempts in all.

Coming back after a loss needs a new login, so the engine keeps the password in memory until the VPN is disconnected.
With **Automatic** the service keeps it too while IKEv2 is in use, because OpenConnect may need it. The login name is
replaced in the log of the library. The engine reads no `strongswan.conf` and no `openssl.cnf`, and loads OpenSSL
modules and `wintun.dll` only from the folder of the program. It does not follow IKE redirects.

## Automatic

A profile has one of the types **Automatic** (`auto`), **IKEv2** (`ikev2`) or an OpenConnect protocol. Automatic
begins with IKEv2 and goes on over OpenConnect by itself, with the login and password already typed, when:

- the server is silent on UDP 500 and 4500 (found out in about five seconds) or has no IPv4 address;
- there is no common encryption, the certificate is not trusted or has another name, or the server refuses at once;
- the login worked, but the networks, the address or the tunnel cannot be used, or [no data comes
  through](#proof-that-data-comes-through);
- the engine is missing, crashes before it is connected, or says nothing.

A refused password ends the attempt: at the other door it would count as one more wrong login. The type **IKEv2**
never changes over. The window says which kind is in use and why.

## Routes

The client asks for `0.0.0.0/0`, and the server narrows that to the networks it offers. The ranges are cut into exact
prefixes. Loopback, link-local and multicast networks, or more than 2048 prefixes, end the connection: a list
installed in part would let some traffic go around the VPN.

The list may change while connected: the routes follow all open CHILD_SAs whenever one is opened, closed or rekeyed.
strongSwan since 6.0.2 offers only the old list on a rekey, so a small patch
([`strongswan-6.2.0-rekey-widen.patch`](../patches/strongswan-6.2.0-rekey-widen.patch)) lets new networks appear. On
macOS a network that already has a route of its own, for example the one the computer is in, keeps it.

For a full tunnel the default route of the computer stays, and more specific ones are put over it:

- **Windows:** two halves, `0.0.0.0/1` and `128.0.0.0/1`.
- **macOS:** eight routes, `1.0.0.0/8`, `2.0.0.0/7` and so on up to `128.0.0.0/1`. macOS looks for its own default
  route under the address `0.0.0.0`, whatever the mask of what it finds. A tunnel route that begins at zero takes that
  place, and every socket bound to Wi-Fi or a cable gets "No route to host", the VPN's own packets included. Only
  `0.0.0.0/8`, where nobody can be reached, stays outside.

On macOS the engine also asks the system whether a bound socket still has a way to the server, after the routes change
and every second while the server is silent. If the routes of the tunnel are in the way, the tunnel is given up.

## DNS

Name servers count only if the networks of the server lead to them. If the server names domains and not all traffic
goes through the VPN, only names in these domains are asked for there; all others are resolved as before. Otherwise
the servers are set for all names.

- **Windows:** an NRPT rule for the domains, or the DNS setting of the interface. If group policy has NRPT rules, the
  rule is put beside them, because Windows then reads only those. The rule is volatile and does not survive a restart.
- **macOS:** keys in the dynamic store of the system that belong to the session of the process and vanish with it.

## Proof that data comes through

A network may let IKE pass and drop ESP, which is another kind of packet on the same port. So "connected" is said only
after an answer has come out of the tunnel. The engine asks the name server of the VPN (a DNS question and a ping)
once a second for up to 6 seconds, and sends a ping that goes one hop only, to which the server itself can reply.
These packets go directly into the tunnel, past routes and firewall. Only an answer to something this computer began
counts. A packet that merely arrives proves nothing about the way out.

- **Nothing comes back:** Automatic connects OpenConnect. With IKEv2 alone it stays connected, and the window says so.
- **The system itself refuses the packets:** found after 2 seconds, and not blamed on the network.
- **While connected:** the question is repeated after a change of the network, and when packets have been leaving for
  12 seconds without any answer. Then the server is asked over IKE first: if it is silent too, this is a loss.
- **Memory:** if OpenConnect gets through where the data of IKEv2 did not, Automatic begins with OpenConnect for this
  server in this network for a day. The service keeps this in memory only.
- **No name server:** the connection is reported at once; only the traffic of the computer can show a fault later.

**Packet size.** The tunnel takes packets of 1400 bytes unless the profile sets another size. Once data flows, the
engine sends pings of the full size. If they do not come back and pings of 1280 bytes do, the tunnel goes down to
1280. A size set by a person is never changed. ESP is always wrapped in UDP.

## Another network, and coming back after a loss

**Another network.** The engine watches addresses and routes. After a change it binds its sockets to the new interface
and lets the server know the new address (MOBIKE). The session, its address and its routes stay, and there is no new
login. If the server does not answer within 8 seconds, the connection is shown as lost.

**A loss without a change** is found by dead peer detection, within about a minute. IKEv2 then logs in again for as
long as it takes. The tunnel and its routes stay meanwhile, so traffic for the VPN does not go around it. If the
server closes only the data channel and keeps the session, a new channel is asked for after 3 seconds, and a new login
follows after 12.

**Changing over to OpenConnect** (Automatic only) needs proof that the server is there:

1. The service connects to the ordinary TLS port of the server, past the tunnel, and checks the certificate. The
   sign-in page of a public Wi-Fi network does not pass for the server.
2. The server is there for 10 seconds and IKEv2 stays silent, or for 30 seconds if it does speak but the login does
   not complete (2 seconds if only the data is missing): OpenConnect logs in past the tunnel, which still stands.
3. If it is let in, the tunnels are exchanged. For a moment there is none, and without the kill switch traffic goes
   out directly in that moment.
4. If not, or if IKEv2 has come back meanwhile, IKEv2 goes on. The next try waits twice as long, and after a refused
   password or an unanswered question there is none until the connection is back.

A working OpenConnect connection is not moved back; the next Connect decides anew.

## Kill switch

For the time of an IKEv2 session the kill switch lets UDP 500 and 4500 through to the known IPv4 addresses of the
server, besides the ports of OpenConnect:

| | Who may use it | How long it lasts |
| --- | --- | --- |
| Windows (WFP) | the file `ocgui-ikev2.exe`, run as LocalSystem | the filters belong to the running service and vanish with it |
| macOS (PF) | processes of root (label `ocgui_ks_ike`) | taken back at the end of the session and when the service starts |

The permit is not part of the saved settings that restore the block after a restart. The tunnel is let through only
after the engine has reported it, with exactly the address assigned to it. If the tunnel goes, the block stays. If the
firewall cannot make the exception, IKEv2 is not started. More in [windows-architecture.md](windows-architecture.md)
and [macos-killswitch.md](macos-killswitch.md).

## Cleaning up after a crash

Interface, address and routes belong to the process and go with it. The service runs `ocgui-ikev2 --clean` when it
starts and after an engine that did not end properly; every engine does the same before it connects.

On Windows the NRPT rule is removed, and so are the routes into the tunnel of an engine that hangs. A system-wide lock
keeps a late clean-up from touching a new connection. On macOS there is nothing to remove. An engine that does not
stop within 5 seconds is killed; if even that fails, the service goes on without it. On Windows `--recover-killswitch`
opens the network first and deals with the service and the engine after that.

## Limits

- IPv4 only, to the server and in the tunnel. Without the kill switch, IPv6 traffic goes its ordinary way.
- Login and password only, no client certificates. EAP-GTC is compiled in, but no test covers it.
- Revocation of the server certificate is not checked. The engine parses packets with all the rights of the service.
- If the server allows only some protocols or ports of a network, the rest is dropped and does not go around the VPN.
- On macOS only the authorities in the program's own list are trusted, not those in the keychain.

## Tests

- **Unit tests** (`tests/ikev2/*_test.c`): ranges and routes, names in certificates, probes, who began an exchange,
  the short log, and on macOS the answer of the system about bound sockets.
- **Engine** (`tests/ikev2/engine_test.py`): the engine without a tunnel against a gateway on the same computer:
  certificates, passwords, losses, dropped data, rekeying. It needs no special rights.
- **Service** (`tests/Ikev2ServiceTest.cpp`): the service with the real engine and the real OpenConnect library
  against two servers at one address, including the change from one to the other.
- **Installed program** (`tests/ikev2/scenario.py`, `mac_scenario.py`): connecting, losses, the kill switch, killed
  processes, updates and a clean installation. The Windows scenario runs against strongSwan and ocserv, the macOS one
  against the gateway of the tests. Both change routes, DNS and the firewall: run them only on a disposable machine.

Except for the route calculation, the unit, engine and service tests are part of the build on macOS only. strongSwan
([licence](third-party/strongswan-6.2.0-LICENSE.txt)) is built by `scripts/build-strongswan.sh`; without it there is
no IKEv2 in the program.
