Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "nsDialogs.nsh"
!include "FileFunc.nsh"
Name "OpenConnect VPN + Kill Switch ${VERSION}"
OutFile "${OUTFILE}"
InstallDir "$PROGRAMFILES64\OpenConnect-GUI-KillSwitch"
RequestExecutionLevel admin
ShowInstDetails show
ShowUninstDetails show
!define MUI_ABORTWARNING
; No column for descriptions nobody wrote: it cut off the names of the components.
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_ICON "..\src\openconnect-gui.ico"
!define MUI_UNICON "..\src\openconnect-gui.ico"
!insertmacro MUI_PAGE_WELCOME
Page custom ChoicePage ChoicePageLeave
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
UninstPage custom un.UserDataPage un.UserDataPageLeave
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"
!insertmacro MUI_LANGUAGE "Russian"
; Every text shown by this script, in both languages. This script itself is
; plain ASCII; the texts are UTF-8 and are read as such on any build machine.
; (makensis looks for the file next to this script.)
!include /CHARSET=UTF8 "windows-killswitch-strings.nsh"

Var InterfaceWasOpen
; What to do on a computer that has the program: "update", "clean" or "remove".
Var Choice
Var ChoiceUpdateButton
Var ChoiceCleanButton
Var ChoiceRemoveButton
Var UserDataBox
Var ForgetUser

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
    FileSeek $R8 0 END $R6
    ; Every installation adds to it. A new one begins when it has grown.
    ${If} $R6 > 524288
      FileClose $R8
      FileOpen $R8 "$INSTDIR\installer.log" w
    ${EndIf}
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
  StrCpy $Choice "update"
  ; For a silent installation: /S /CLEAN removes the installed program with all
  ; of its settings first. Without it /S is an update, as it always was.
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/CLEAN" $R1
  ${IfNot} ${Errors}
    StrCpy $Choice "clean"
  ${Else}
    Call KeepEarlierChoices
  ${EndIf}
  ClearErrors
FunctionEnd

; Shown only where the program is installed.
Function ChoicePage
  ${IfNot} ${FileExists} "$INSTDIR\Uninstall.exe"
    Abort
  ${EndIf}
  ReadRegStr $1 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DisplayVersion"
  !insertmacro MUI_HEADER_TEXT "$(ChoiceTitle)" "$(ChoiceSubtitle) $1"
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateRadioButton} 0 4u 100% 11u "$(ChoiceUpdate) ${VERSION}"
  Pop $ChoiceUpdateButton
  ${NSD_CreateLabel} 12u 16u -12u 18u "$(ChoiceUpdateText)"
  Pop $0
  ${NSD_CreateRadioButton} 0 42u 100% 11u "$(ChoiceClean)"
  Pop $ChoiceCleanButton
  ${NSD_CreateLabel} 12u 54u -12u 27u "$(ChoiceCleanText)"
  Pop $0
  ${NSD_CreateRadioButton} 0 89u 100% 11u "$(ChoiceRemove)"
  Pop $ChoiceRemoveButton
  ${NSD_CreateLabel} 12u 101u -12u 18u "$(ChoiceRemoveText)"
  Pop $0
  ${If} $Choice == "clean"
    ${NSD_Check} $ChoiceCleanButton
  ${ElseIf} $Choice == "remove"
    ${NSD_Check} $ChoiceRemoveButton
  ${Else}
    ${NSD_Check} $ChoiceUpdateButton
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function ChoicePageLeave
  ${NSD_GetState} $ChoiceRemoveButton $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $Choice "remove"
    ; The uninstaller asks for itself and shows what it does.
    ClearErrors
    Exec '"$INSTDIR\Uninstall.exe"'
    ${If} ${Errors}
      MessageBox MB_ICONSTOP "$(MsgNoUninstaller)"
      Abort
    ${EndIf}
    Quit
  ${EndIf}
  ; What an update keeps switched off is offered again to a clean installation.
  Call OfferEverything
  ${NSD_GetState} $ChoiceCleanButton $0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $Choice "clean"
  ${Else}
    StrCpy $Choice "update"
    Call KeepEarlierChoices
  ${EndIf}
FunctionEnd

; "Clean": the uninstaller of the installed version does its work first. Its
; own network rules go with it, so the internet is open until the new version
; is there and somebody turns the block on.
Function RemoveInstalledProgram
  DetailPrint "$(StatusCleaning)"
  SetOutPath "$INSTDIR"
  File "${STAGE}\close-interface.exe"
  !insertmacro CloseInterface ""
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgInterfaceNotClosed)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ; Where nobody is at the desktop there is nobody whose data could be meant.
  !insertmacro Run "" "Delete the data of the desktop user" '"$INSTDIR\close-interface.exe" --forget-user'
  InitPluginsDir
  SetOutPath "$PLUGINSDIR" ; a folder somebody works in cannot be removed
  CopyFiles /SILENT "$INSTDIR\Uninstall.exe" "$PLUGINSDIR\previous-uninstall.exe"
  ClearErrors
  ExecWait '"$PLUGINSDIR\previous-uninstall.exe" /S _?=$INSTDIR' $0
  ${If} ${Errors}
    StrCpy $0 "error"
  ${EndIf}
  ${If} $0 != 0
    MessageBox MB_ICONSTOP "$(MsgNotRemoved)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ClearErrors
FunctionEnd

Section "$(SecMain)" Main
  SectionIn RO
  ${If} $Choice == "clean"
  ${AndIf} ${FileExists} "$INSTDIR\Uninstall.exe"
    Call RemoveInstalledProgram
  ${EndIf}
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
  ; The process of the service can live a little longer than the service, and a
  ; scanner can hold the file. Left to itself a silent installer passes over a
  ; file in use and says nothing: the update "succeeds" and the old program
  ; stays. Nothing has been replaced yet, so here it is still easy to go back.
  StrCpy $1 0
  program_in_use:
  ClearErrors
  FileOpen $3 "$INSTDIR\openconnect-gui.exe" a
  ${If} ${Errors}
    ${If} $1 == 0
      DetailPrint "$(StatusInUse)"
    ${EndIf}
    IntOp $1 $1 + 1
    ${If} $1 <= 40
      Sleep 500
      Goto program_in_use
    ${EndIf}
    !insertmacro Run "" "Start the previous service again" '"$INSTDIR\openconnect-gui.exe" --install-service'
    MessageBox MB_ICONSTOP "$(MsgFilesInUse)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  FileClose $3
  fresh:
  SetOutPath "$INSTDIR"
  ; "try": no question about a single file, but the error flag for any of them.
  SetOverwrite try
  StrCpy $1 0
  copy_files:
  ClearErrors
  File /r "${STAGE}\*"
  ${If} ${Errors}
    IntOp $1 $1 + 1
    ${If} $1 <= 5
      DetailPrint "$(StatusInUse)"
      Sleep 2000
      Goto copy_files
    ${EndIf}
    ${If} ${FileExists} "$INSTDIR\Uninstall.exe"
      !insertmacro Run "" "Start the service again" '"$INSTDIR\openconnect-gui.exe" --install-service'
    ${EndIf}
    MessageBox MB_ICONSTOP "$(MsgFilesInUse)" /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  SetOverwrite on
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
  ; office.json says how the office network of a company is recognised
  ; (docs/office-mode.md). One placed next to the installer is used first, then
  ; the one of a build with a preset. The program checks the file itself and
  ; keeps an installed one that is newer. A copy stays as office.default.json:
  ; the settings can put it back. A refused file is no failed installation: the
  ; reason is in installer.log.
  StrCpy $0 1
  ${If} ${FileExists} "$EXEDIR\office.json"
    !insertmacro Run "" "Install the office.json next to the installer" '"$INSTDIR\openconnect-gui.exe" --office-policy-install "$EXEDIR\office.json" --from-installer'
    ${If} $0 != 0
      DetailPrint "$(StatusNoOffice)"
    ${EndIf}
  ${EndIf}
  !ifdef PRESET_OFFICE
    ${If} $0 != 0
      InitPluginsDir
      File "/oname=$PLUGINSDIR\office.json" "${PRESET_OFFICE}"
      !insertmacro Run "" "Install the office.json of this build" '"$INSTDIR\openconnect-gui.exe" --office-policy-install "$PLUGINSDIR\office.json" --from-installer'
      ${If} $0 != 0
        DetailPrint "$(StatusNoOffice)"
      ${EndIf}
    ${EndIf}
  !endif
  ; Room for an office.json that is written into the finished installer later
  ; (scripts/preset-builds.py fill-office), so that one built installer can be
  ; prepared for any office network. Not compressed: it is replaced byte by
  ; byte. Left as it is, it says nothing.
  !ifdef PRESET_OFFICE_ROOM
    ${If} $0 != 0
      InitPluginsDir
      SetCompress off
      File "/oname=$PLUGINSDIR\office.json" "${PRESET_OFFICE_ROOM}"
      SetCompress auto
      ClearErrors
      FileOpen $3 "$PLUGINSDIR\office.json" r
      FileRead $3 $2
      FileClose $3
      StrCpy $2 $2 17
      ${If} $2 != "OCGUI-OFFICE-ROOM"
        !insertmacro Run "" "Install the office.json written into this installer" '"$INSTDIR\openconnect-gui.exe" --office-policy-install "$PLUGINSDIR\office.json" --from-installer'
        ${If} $0 != 0
          DetailPrint "$(StatusNoOffice)"
        ${EndIf}
      ${EndIf}
      ClearErrors
    ${EndIf}
  !endif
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

; --autostart: at sign-in the program starts as the icon next to the clock.
; Started by a person (a shortcut, the Start menu), it opens its window.
Section "$(SecStartup)" Startup
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "OpenConnectKillSwitch" '$\"$INSTDIR\openconnect-gui.exe$\" --autostart'
SectionEnd

; On the desktop of every user of this computer.
Section "$(SecDesktop)" Desktop
  CreateShortCut "$DESKTOP\OpenConnect.lnk" "$INSTDIR\openconnect-gui.exe"
SectionEnd

; DesktopShortcut: 1 - this installer made the shortcut, 0 - it was declined.
; A shortcut that is not wanted any more goes, but only one made here: another
; file of that name is somebody else's. The next update reads the mark, too
; (KeepEarlierChoices).
Section "-Settle the desktop shortcut"
  SectionGetFlags ${Desktop} $0
  IntOp $0 $0 & 1
  ReadRegStr $1 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DesktopShortcut"
  ${If} $0 == 0
  ${AndIf} $1 == "1"
    Delete "$DESKTOP\OpenConnect.lnk"
  ${EndIf}
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DesktopShortcut" "$0"
SectionEnd

; The installer closed the window on this desktop, so it opens it again: for
; the person at the desktop, without the installer's administrator rights.
; Where that is not possible the installation is complete all the same.
; A silent update (deployed to many computers) brings back the icon next to
; the clock and puts no window in front of whoever is working there.
Section "-Open the interface again"
  ${If} $InterfaceWasOpen == 1
    DetailPrint "$(StatusReopen)"
    ${If} ${Silent}
      !insertmacro Run "" "Open the interface again" '"$INSTDIR\close-interface.exe" --start "$INSTDIR\openconnect-gui.exe" --tray'
    ${Else}
      !insertmacro Run "" "Open the interface again" '"$INSTDIR\close-interface.exe" --start "$INSTDIR\openconnect-gui.exe"'
    ${EndIf}
    ${If} $0 != 0
      DetailPrint "$(StatusNotReopened)"
    ${EndIf}
  ${EndIf}
SectionEnd

; An update starts from what this computer has now: a login item that was
; switched off stays off, and a desktop shortcut that was declined or that
; somebody deleted does not come back. Both can be chosen again on the page with
; the components. Versions up to 1.4.1 had no desktop shortcut: an update from
; them offers it. Every version writes DisplayVersion last: without it an
; earlier installation stopped half-way, and what it left says nothing about
; what anybody wanted.
; (This stands after the sections because it needs their numbers.)
Function KeepEarlierChoices
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DisplayVersion"
  ${If} $0 == ""
    Return
  ${EndIf}
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Run" "OpenConnectKillSwitch"
  ${If} $0 == ""
    SectionGetFlags ${Startup} $0
    IntOp $0 $0 & 0xFFFFFFFE
    SectionSetFlags ${Startup} $0
  ${EndIf}
  ReadRegStr $1 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DesktopShortcut"
  ${If} $1 == "1"
  ${AndIfNot} ${FileExists} "$DESKTOP\OpenConnect.lnk"
    StrCpy $1 "0"
  ${EndIf}
  ${If} $1 == "0"
    SectionGetFlags ${Desktop} $0
    IntOp $0 $0 & 0xFFFFFFFE
    SectionSetFlags ${Desktop} $0
  ${EndIf}
FunctionEnd

; Both components chosen, as on a computer that has never had the program.
Function OfferEverything
  SectionGetFlags ${Startup} $0
  IntOp $0 $0 | 1
  SectionSetFlags ${Startup} $0
  SectionGetFlags ${Desktop} $0
  IntOp $0 $0 | 1
  SectionSetFlags ${Desktop} $0
FunctionEnd

Function un.onInit
  StrCpy $ForgetUser 0
  ${GetParameters} $R0
  ClearErrors
  ${GetOptions} $R0 "/USERDATA" $R1
  ${IfNot} ${Errors}
    StrCpy $ForgetUser 1
  ${EndIf}
  ClearErrors
FunctionEnd

Function un.UserDataPage
  !insertmacro MUI_HEADER_TEXT "$(UserDataTitle)" "$(UserDataSubtitle)"
  nsDialogs::Create 1018
  Pop $0
  ${If} $0 == error
    Abort
  ${EndIf}
  ${NSD_CreateCheckbox} 0 6u 100% 11u "$(UserData)"
  Pop $UserDataBox
  ${NSD_CreateLabel} 12u 19u -12u 27u "$(UserDataText)"
  Pop $0
  ${If} $ForgetUser == 1
    ${NSD_Check} $UserDataBox
  ${EndIf}
  nsDialogs::Show
FunctionEnd

Function un.UserDataPageLeave
  ${NSD_GetState} $UserDataBox $0
  StrCpy $ForgetUser 0
  ${If} $0 == ${BST_CHECKED}
    StrCpy $ForgetUser 1
  ${EndIf}
FunctionEnd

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
  ${If} $ForgetUser == 1
  ${AndIf} ${FileExists} "$INSTDIR\close-interface.exe"
    !insertmacro Run "un." "Delete the data of the desktop user" '"$INSTDIR\close-interface.exe" --forget-user'
    ${If} $0 != 0
      DetailPrint "$(StatusUserDataLeft)"
    ${EndIf}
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
  ReadRegStr $0 HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch" "DesktopShortcut"
  ${If} $0 == "1"
    Delete "$DESKTOP\OpenConnect.lnk"
  ${EndIf}
  DeleteRegKey HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\OpenConnectKillSwitch"
  RMDir /r "$SMPROGRAMS\OpenConnect Kill Switch"
SectionEnd
