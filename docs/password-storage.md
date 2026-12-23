# The saved VPN password

[Русская версия](password-storage.ru.md)

The application can remember the VPN password if you ask it to. Before every
connection that uses the saved password it asks you to confirm that you are at
the computer. Without the confirmation the password is not read; there is no way
around it.

## Where the password is

| System | Store | Entry name |
| --- | --- | --- |
| macOS | the "login" keychain | `OpenConnect VPN + Kill Switch: server/user` |
| Windows | Credential Manager, "Generic Credentials" | `OpenConnect-GUI-KillSwitch/vpn-password/server/user` |

The server is written in lower case, and the port is added when it is not 443:
`vpn.example.org:8443/ivan`. An IPv6 address is written in square brackets:
`[2001:db8::1]:8443/ivan`. Each pair of server and user has its own entry; a
password is never offered to another server or under another user name.

Names that differ only in the case of letters (`Ivan` and `ivan`) are different
users. Windows Credential Manager does not tell entry names apart by case, so on
Windows such names share one entry for a server. It belongs to the name whose
password was saved last; for the other name the password has to be typed again.
On macOS each name has its own entry.

The password is not in the application's settings, files or logs. The system
service does not read the store: it receives the password exactly as it receives
one typed by hand.

## What confirms the person

- macOS: Touch ID or Apple Watch, and when they are absent or fail, the password
  of the Mac account.
- Windows: Windows Hello (PIN, fingerprint, face). When Windows Hello is not set
  up, the password of the Windows account; it is really checked.

The Touch ID and Windows Hello prompts wait 100 seconds for an answer. With no
answer the application takes it that nobody confirmed and asks for the VPN
password in its own window.

If you press Cancel or Disconnect while the prompt is on screen, the Touch ID or
Windows Hello prompt is closed. The Windows account-password prompt stays until
you close it; what is typed there no longer has any effect. On Windows without
Windows Hello at most one account-password prompt is open at a time; while it
stays open, the application asks for the VPN password in its own window.

A person cannot be confirmed:

- on a Mac whose account has no password. The application sees this beforehand
  and does not save a password;
- on Windows without Windows Hello when the account has no password. This is
  found out at the first attempt to take the saved password: it is not handed
  out, and until it is restarted the application saves no new passwords. The
  entry already saved stays in Credential Manager until you remove it: in the
  server settings after restarting the application, or by hand (see below).

## What protects the entry

**macOS.** The confirmation is asked by the application, not by the system. Only
a program signed with a developer certificate can have macOS tie an entry to
Touch ID; this application is signed without one, and the system refuses (error
-34018). Against other programs the entry is guarded by the keychain: a program
that did not create it gets a prompt from macOS and needs the keychain password.

Because of the signature without a certificate, the keychain knows the
application by the contents of its code. After every update the code is
different, so on the first connection, after Touch ID, macOS asks once whether
the application may take the entry from the keychain. Type the keychain password
(usually the password you log in to the Mac with) and press "Always Allow"; the
question does not come back until the next update. With "Allow" it comes back at
every connection.

**Windows.** Credential Manager keeps the entry encrypted for your account. Any
program running under your account can read it without a question. The Windows
Hello confirmation is a rule of this application, not of the system.

## What it does not protect against

- A person at the unlocked computer who knows your account password or whose
  fingerprint is enrolled.
- On Windows, a program running under your account: it reads the entry directly.
- On macOS, a program running under your account, if you allow it in the
  keychain prompt or if it manages to run its code inside this application.

If someone else uses the computer under your account, do not save the password.

## How to remove the entry by hand

**macOS.** Open Keychain Access, choose the "login" keychain, search for
`OpenConnect VPN + Kill Switch`, select the entry and delete it. The system may
ask for a password.

**Windows.** Control Panel → Credential Manager → Windows Credentials → Generic
Credentials. Expand the entry whose name begins with
`OpenConnect-GUI-KillSwitch/vpn-password/` and press Remove. The same from a
command prompt:

```
cmdkey /delete:"OpenConnect-GUI-KillSwitch/vpn-password/vpn.example.org/ivan"
```

Uninstalling the application does not remove the entry.
