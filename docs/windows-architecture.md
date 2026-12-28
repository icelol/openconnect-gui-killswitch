# Windows network service and filtering

The GUI uses the same authenticated command/status model as the macOS client.
It runs with `asInvoker`. SCM starts `OpenConnectKillSwitch` as LocalSystem from a
fixed protected Program Files directory. The installer and recovery commands need
administrator rights; ordinary ON/OFF requests do not.

The service stores who controls it (`service.json`: `"users"`, `everyone` or `installer`, and
the SID of the account it was installed from) and the selected firewall intent in an
administrator/System-only ProgramData directory. Neither passwords
nor authentication cookies are persisted by the service. The GUI authenticates
the pipe server against SCM's service PID and configured account. The service
impersonates the authenticated pipe client token on each message and checks the
account, the kind of its logon and its session. With `everyone` it takes local, domain and
Entra ID accounts with an interactive or remote-desktop logon; never the guest, a network,
batch, service or delegated logon, nor an interactive one made in the session of the services.
The account of the installation and administrators keep their scheduled tasks, with either
choice. The access list of the pipe says the same in the terms of Windows: SYSTEM and
Administrators, the account of the installation, and with `everyone` the group INTERACTIVE,
which may read and write and not change the list. No status is sent before authentication.

A VPN session belongs to the account that connected it: questions of the login go to its
clients only. Clients of other accounts get `vpn.other` = true in the status and may
disconnect; the clients of the owner are then told (`ended`), so that none of them brings
the session back. Arbitrary scripts, files, proxy settings and client
certificate paths are not accepted through IPC.

The log of the service lies in the same directory and only administrators can read it.
For the report for support the command `service-log` gives its end to the clients that may
give the other commands: at most 1 MB together with the file before it, in parts of up to
48 KB. The client does not choose which files are read; a link, a file with a second name
and one that somebody besides an administrator can change are not opened.

With the field `logs` in `office.json` the service sends this log to a server of the
company by itself: a minute after the VPN is connected and then every two hours. The
connection is bound to the address the computer has in the tunnel and to its adapter
(`IP_UNICAST_IF`), so only the filter of the tunnel lets it through; without a tunnel
nothing leaves. Next to the log lies `log-upload.json`, at most 64 KB: up to which place
everything was sent. In the status of the service this is the part `logs`: `server`, `last`,
`error`. [What is sent and what the server answers](office-mode.md#the-log-of-the-service-on-a-server-of-the-company).

The privileged runtime uses administrator/System-only temporary storage and a
System32 command search path. The bundled route script and Wintun extraction do
not use a user-writable global temporary directory.

WFP owns a project-specific persistent provider and sublayer. Four persistent
ALE filters block outbound and inbound-initiated traffic for IPv4 and IPv6.
Higher-weight rules inside the same sublayer allow loopback, system DHCP and
limited IPv6 neighbor discovery. Outbound VPN endpoint permissions match numeric
addresses, ports, this runtime's App ID **and the LocalSystem SID**. Another
process or a desktop-user copy of the same executable does not inherit them.

The service may briefly allow its own DNS to adapter-configured resolvers when a
new gateway must be resolved. It validates transaction ID, exact question, class,
record lengths, compression and CNAME ownership before accepting A/AAAA data.
DNS permissions disappear after resolution. There is no permanent general DNS
exception and no fixed external resolver.

Outside the office the service learns the address of the test page of Windows the same way,
to notice the
[sign-in page of a Wi-Fi network](office-mode.md#the-sign-in-page-of-a-wi-fi-network). For
the time of the question there are at most two more dynamic filters "OpenConnect check
server": TCP to these addresses, port 80, the App ID of the service and the LocalSystem SID.
They are deleted after the question and end with the service in any case.

Tunnel permissions match the assigned local address and the exact LUID of the interface
that owns it. A next-hop or arrival interface is not asked for: after any change of the
filters Windows judges a running connection by its next packet, also by one of the other
direction, and does not know them then. The service verifies the
adapter is up and owns the negotiated address. Server redirects and negotiated
DTLS ports are added only for the active session. New gateway/adapter permissions
replace previous dynamic permits inside one WFP transaction.

In the office the mode ["Outside the office"](office-mode.md#blocking-outside-the-office)
adds exceptions to the same block. A permit that works without the service is always
bound to the adapter (LUID) **and** to the own address there, so it does not match in
another network and Windows itself keeps that one closed. Whatever would match in every
network (broadcasts, multicasts, link-local IPv6, the networks of virtual machines)
belongs to the dynamic session and goes with the service, like everything a person has
opened by hand. Only the process of the service reaches the servers by which the office
is recognised, just like the VPN gateway.

For a network [allowed by a person](local-network.md#printers-and-other-devices-at-home) the
service adds eight IPv4 filters, all in the dynamic session: they go with the service. Their
conditions are the adapter (LUID), the own address and the addresses of the subnet without
the router's; a filter of a greater weight closes the ports 53 and 853. Windows itself lets
answers of an open connection through, so incoming permits exist only for answers to a search
for devices (UDP from the ports 1900, 3702 and 5353). The Windows Firewall works as always and
may close the search in a public network. The service adds none of them for a network whose
addresses overlap the `networks` of `office.json`, nor, while the tunnel is up, for one that
overlaps a network the VPN server routes into it
([why](local-network.md#addresses-of-the-company-stay-closed)); the filters themselves do
not know these ranges.

Blocking filters persist across service exit. Endpoint and tunnel permits belong
to a dynamic WFP session, so they disappear if the service exits or crashes. On
restart only saved primary endpoint addresses are restored; previous tunnel LUIDs
and redirect exceptions are not reused. OFF saves explicit intent, deletes only
the project's provider objects and verifies the absence of its filters.
An update stops the runtime while retaining persistent filters and intent.

Policy changes trigger ALE reauthorization of existing flows. No global
connection-table reset or Windows Firewall policy reset is used. Other firewall
products may still deny traffic; this service does not claim to override them.
This is not protection against a local administrator, SYSTEM-level malware, a
kernel driver or an administrator who disables BFE. Early boot before BFE,
forwarded/bridged traffic and endpoint security products require separate target
validation; they are not claimed as covered by the hosted test.

Primary references:

- [WFP object lifetimes and transactions](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)
- [ALE reauthorization](https://learn.microsoft.com/en-us/windows/win32/fwp/ale-re-authorization)
- [Application and user conditions](https://learn.microsoft.com/en-us/windows/win32/fwp/permitting-and-blocking-applications-and-users)
- [Conditions supported at each layer](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)

A program of its own, `ocgui-ikev2.exe`, speaks IKEv2 with the server; the service starts it. For
the time of such a session UDP 500 and 4500 are open to the addresses of the server, for that
file run as LocalSystem only. The saved rules do not contain that permit: after the VPN ends and
after a restart the ports are closed. The tunnel is Wintun as well, with the same rules.
