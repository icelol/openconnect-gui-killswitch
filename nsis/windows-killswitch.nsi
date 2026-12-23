Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
Name "OpenConnect VPN + Kill Switch ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\OpenConnect-GUI-KillSwitch"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
!define MUI_ABORTWARNING
!define MUI_ICON "..\src\openconnect-gui.ico"
!define MUI_UNICON "..\src\openconnect-gui.ico"
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"
; Every text shown by this script, in both languages. This script itself is
; plain ASCII; the texts are UTF-8 and are read as such on any build machine.
; (makensis looks for the file next to this script.)
!include /CHARSET=UTF8 "windows-killswitch-strings.nsh"

Var InterfaceWasOpen

; Programs started by the installer never write into the list of details.
; Console tools such as icacls answer in the OEM code page of the system (866
; on a Russian Windows) and one line per file; shown in the list of this
; Unicode installer that was unreadable. Their output is decoded (/OEM) and
; goes to installer.log in the program folder; the list of details gets the
; installer's own lines only.
!macro LogFunction UN
Function ${UN}LogCommand
  ClearErrors
  FileOpen $R8 "$INSTDIR\installer.log" a
  ${IfNot} ${Errors}
    FileSeek $R8 0 END
    FileWrite $R8 "$R7: exit=$0$\r$\n"
    FileWrite $R8 "$2$\r$\n"
    FileClose $R8
  ${EndIf}
  ClearErrors
FunctionEnd
!macroend
!insertmacro LogFunction ""
!insertmacro LogFunction "un."

; Runs COMMAND hidden. $0: its exit code (or "error"/"timeout"); $2: its output.
!macro Run UN TITLE COMMAND
  StrCpy $2 ""
  nsExec::ExecToStack /OEM '${COMMAND}'
  Pop $0
  Pop $2
  StrCpy $R7 "${TITLE}"
  Call ${UN}LogCommand
!macroend

; Ends every running interface of the installed program: asks it to leave,
; waits, then ends what is left (nsis/close-interface.cpp). The service and its
; block are not touched. $0 is 0 when no interface is left; $InterfaceWasOpen is
; 1 when one was closed on this desktop.
!macro CloseInterface UN
  !insertmacro Run "${UN}" "Close the running interface" '"$INSTDIR\close-interface.exe" "$INSTDIR\openconnect-gui.exe"'
  ${If} $0 == 10
    StrCpy $InterfaceWasOpen 1
    StrCpy $0 0
  ${ElseIf} $0 == 11
    StrCpy $0 0
  ${EndIf}
!macroend

Function .onInit
  ${IfNot} ${RunningX64}
    MessageBox MB_ICONSTOP "$(MsgNeedsX64)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\OpenConnect-GUI-KillSwitch"
  StrCpy $InterfaceWasOpen 0
FunctionEnd

Section "$(SecMain)" Main
  SectionIn RO
  IfFileExists "$INSTDIR\openconnect-gui.exe" 0 fresh
  ; An update. The running interface keeps the program files open, so it is
  ; closed first, by the installer itself. The installed version may be older
  ; than this command: the installer brings its own copy of the small program
  ; that does it. If the interface cannot be closed, stop here, before the
  ; service is touched.
  DetailPrint "$(StatusClosing)"
  SetOutPath "$INSTDIR"
  File "${STAGE}\close-interface.exe"
  !insertmacro CloseInterface ""
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgInterfaceNotClosed)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ; Stop the prior runtime while preserving persistent protection and ON intent.
  DetailPrint "$(StatusStopping)"
  !insertmacro Run "" "Stop the previous service" '"$INSTDIR\openconnect-gui.exe" --stop-service'
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgServiceNotStopped)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  fresh:
  SetOutPath "$INSTDIR"
  File /r "${STAGE}\*"
  ; A list of servers becomes the default list for the users of this computer,
  ; so nobody has to type the address of the VPN. It holds addresses, no
  ; secrets; the interface checks every entry again. A build made with a preset
  ; (see docs/windows.md) carries such a list inside; a list placed next to the
  ; installer is used instead of it.
  !ifdef PRESET_SERVERS
    File "/oname=default-servers.json" "${PRESET_SERVERS}"
  !endif
  IfFileExists "$EXEDIR\default-servers.json" 0 no_default_servers
  CopyFiles /SILENT "$EXEDIR\default-servers.json" "$INSTDIR\default-servers.json"
  no_default_servers:
  DetailPrint "$(StatusProtecting)"
  ; Ownership must stay with the administrator group, including on runners or
  ; endpoints whose elevated token uses the individual account as default owner.
  ; /Q: icacls reports failures and its summary, not every file.
  !insertmacro Run "" "Set the owner of the installed files" '"$SYSDIR\icacls.exe" "$INSTDIR" /setowner "*S-1-5-32-544" /T /C /Q'
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgOwnership)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ; Remove inherited per-machine writer grants from Program Files. Only SYSTEM
  ; and Administrators may change the runtime; desktop users retain read/execute.
  !insertmacro Run "" "Reset access to the program folder" '"$SYSDIR\icacls.exe" "$INSTDIR" /reset /Q'
  ${If} $0 == 0
    !insertmacro Run "" "Grant access to the program folder" '"$SYSDIR\icacls.exe" "$INSTDIR" /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /Q'
  ${EndIf}
  ${If} $0 == 0
    !insertmacro Run "" "Reset access to the installed files" '"$SYSDIR\icacls.exe" "$INSTDIR\*" /reset /T /C /Q'
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgAccess)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  DetailPrint "$(StatusService)"
  !insertmacro Run "" "Install the service" '"$INSTDIR\openconnect-gui.exe" --install-service'
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgServiceNotInstalled)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  StrCpy $1 0
  ready_retry:
  !insertmacro Run "" "Wait for the service" '"$INSTDIR\openconnect-gui.exe" --service-ready'
  ${If} $0 != 0
    IntOp $1 $1 + 1
    ${If} $1 < 10
      Sleep 500
      Goto ready_retry
    ${EndIf}
    MessageBox MB_ICONSTOP "$(MsgServiceNotReady)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateDirectory "$SMPROGRAMS\OpenConnect Kill Switch"
  CreateShortCut "$SMPROGRAMS\OpenConnect Kill Switch\OpenConnect.lnk" "$INSTDIR\openconnect-gui.exe"
  CreateShortCut "$SMPROGRAMS\OpenConnect Kill Switch\Remove.lnk" "$INSTDIR\Uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DisplayName" "OpenConnect VPN + Kill Switch"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "OpenConnectKillSwitch"
SectionEnd

Section "$(SecStartup)" Startup
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "OpenConnectKillSwitch" '$\"$INSTDIR\openconnect-gui.exe$\"'
SectionEnd

; The installer closed the window on this desktop, so it opens it again: for
; the person at the desktop, without the installer's administrator rights.
; Where that is not possible the installation is complete all the same.
Section "-Open the interface again"
  ${If} $InterfaceWasOpen == 1
    DetailPrint "$(StatusReopen)"
    !insertmacro Run "" "Open the interface again" '"$INSTDIR\close-interface.exe" --start "$INSTDIR\openconnect-gui.exe"'
    ${If} $0 != 0
      DetailPrint "$(StatusNotReopened)"
    ${EndIf}
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetRegView 64
  SetShellVarContext all
  StrCpy $INSTDIR "$PROGRAMFILES64\OpenConnect-GUI-KillSwitch"
  ; The uninstaller closes a running interface itself, before the service is
  ; touched. An installation without the closing program can only be checked.
  DetailPrint "$(StatusClosing)"
  ${If} ${FileExists} "$INSTDIR\close-interface.exe"
    !insertmacro CloseInterface "un."
  ${Else}
    !insertmacro Run "un." "Check that no interface is running" '"$INSTDIR\openconnect-gui.exe" --check-interface-closed'
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgInterfaceNotClosed)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  DetailPrint "$(StatusRemoving)"
  !insertmacro Run "un." "Remove the service and its network rules" '"$INSTDIR\openconnect-gui.exe" --uninstall-service'
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgRulesNotRemoved)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ; Report cleanup failures instead of silently declaring successful removal.
  ClearErrors
  RMDir /r "$APPDATA\OpenConnect-GUI-KillSwitch"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP "$(MsgDataInUse)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ClearErrors
  RMDir /r "$INSTDIR"
  ${If} ${Errors}
    MessageBox MB_ICONSTOP "$(MsgFilesLeft)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  DeleteRegValue HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "OpenConnectKillSwitch"
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch"
  RMDir /r "$SMPROGRAMS\OpenConnect Kill Switch"
SectionEnd
