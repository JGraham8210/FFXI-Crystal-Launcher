Unicode true
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!include "WinVer.nsh"
!include "FileFunc.nsh"
!include "WordFunc.nsh"

!ifndef PACKAGE_DIR
  !error "Define PACKAGE_DIR with the packaged launcher folder."
!endif
!ifndef OUTPUT_FILE
  !error "Define OUTPUT_FILE with the installer destination."
!endif
!ifndef APP_VERSION
  !error "Define APP_VERSION with the numeric 3-part launcher version."
!endif
!ifndef DISPLAY_VERSION
  !define DISPLAY_VERSION "${APP_VERSION}"
!endif

!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\CrystalLauncher"
!define SHORTCUT_NAME "Crystal Launcher"
!define LEGACY_MSI_UPGRADE_CODE "{7B4E2A91-C1D8-4C3B-9E87-54F1A20E2001}"

Name "Crystal Launcher"
OutFile "${OUTPUT_FILE}"
InstallDir "$LOCALAPPDATA\Programs\Crystal Launcher"
InstallDirRegKey HKCU "${UNINSTALL_KEY}" "InstallLocation"
RequestExecutionLevel user
SetCompressor /SOLID lzma
AllowSkipFiles off
BrandingText "Crystal Launcher"

VIProductVersion "${APP_VERSION}.0"
VIFileVersion "${APP_VERSION}.0"
VIAddVersionKey /LANG=0 "ProductName" "Crystal Launcher"
VIAddVersionKey /LANG=0 "CompanyName" "Crystal Launcher"
VIAddVersionKey /LANG=0 "FileDescription" "Crystal Launcher Setup"
VIAddVersionKey /LANG=0 "FileVersion" "${DISPLAY_VERSION}"
VIAddVersionKey /LANG=0 "ProductVersion" "${DISPLAY_VERSION}"
VIAddVersionKey /LANG=0 "LegalCopyright" "FINAL FANTASY XI and PlayOnline are trademarks of Square Enix."

!define MUI_ICON "${__FILEDIR__}\..\assets\crystal.ico"
!define MUI_UNICON "${__FILEDIR__}\..\assets\crystal.ico"
!define MUI_ABORTWARNING
!define MUI_WELCOMEPAGE_TEXT "Install Crystal Launcher ${DISPLAY_VERSION} for your Windows account.$\r$\n$\r$\nChoose any installation folder (including existing custom locations on other drives). Saved accounts and settings are stored separately and preserved."
!define MUI_FINISHPAGE_RUN "$INSTDIR\Crystal-Launcher.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Launch Crystal Launcher"
!insertmacro MUI_PAGE_WELCOME
!define MUI_PAGE_CUSTOMFUNCTION_LEAVE CheckDestination
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_LANGUAGE "English"

Var SetupMutex

!macro ClaimSetupMutex
  System::Call 'kernel32::CreateMutexW(p 0, i 0, w "Local\${SHORTCUT_NAME}.Setup") p.s ?e'
  Pop $0
  Pop $SetupMutex
  ${If} $SetupMutex == 0
  ${OrIf} $0 == 183
    MessageBox MB_OK|MB_ICONSTOP "Another Crystal Launcher setup or uninstall is already running. Close it and try again." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
!macroend

!macro AssertNotRunning FILE_PATH MSG
  System::Call 'kernel32::GetFileAttributesW(w "${FILE_PATH}") i.r0'
  ${If} $0 != -1
    IntOp $0 $0 & 0x410
    ${If} $0 == 0
      System::Call 'kernel32::CreateFileW(w "${FILE_PATH}", i 0x40000000, i 0, p 0, i 3, i 0x80, p 0) p.r1 ?e'
      Pop $2
      ${If} $1 == -1
      ${OrIf} $1 == 0
        ${If} $2 == 32
          MessageBox MB_OK|MB_ICONSTOP "${MSG}" /SD IDOK
          SetErrorLevel 1
          Abort
        ${EndIf}
      ${Else}
        System::Call 'kernel32::CloseHandle(p $1)'
      ${EndIf}
    ${EndIf}
  ${EndIf}
!macroend

Function .onInit
  SetShellVarContext current
  SetRegView 64
  !insertmacro ClaimSetupMutex
  ${IfNot} ${RunningX64}
    MessageBox MB_OK|MB_ICONSTOP "Crystal Launcher requires 64-bit Windows." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_OK|MB_ICONSTOP "Crystal Launcher requires Windows 10 or later." /SD IDOK
    SetErrorLevel 1
    Quit
  ${EndIf}
  ; Enforce explicit /D= from the raw Win32 command line (NSIS strips /D= from $CMDLINE
  ; and strips '/' on direct assignment to $INSTDIR, so normalize before setting $INSTDIR).
  System::Call 'kernel32::GetCommandLineW() w.r0'
  ClearErrors
  ${WordFindS} "$0" " /D=" "E+1}" $1
  ${IfNot} ${Errors}
    StrCpy $R8 $1
    Call ValidateDestination
  ${EndIf}
  ClearErrors
FunctionEnd

Function CheckDestination
  StrCpy $R8 "$INSTDIR"
  Call ValidateDestination
FunctionEnd

Function ValidateDestination
  ; Require an explicit drive (X:\ or X:/) or UNC (\\server\...) path before GetFullPathNameW.
  StrCpy $0 "$R8" 2
  ${If} $0 == "\\"
    StrCpy $1 "$R8" 1 2
    ${If} $1 == ""
    ${OrIf} $1 == "?"
    ${OrIf} $1 == "."
    ${OrIf} $1 == "\"
      Goto bad_path
    ${EndIf}
  ${Else}
    StrCpy $1 "$R8" 1 1
    StrCpy $2 "$R8" 1 2
    ${If} $1 != ":"
      Goto bad_path
    ${EndIf}
    ${If} $2 != "\"
    ${AndIf} $2 != "/"
      Goto bad_path
    ${EndIf}
  ${EndIf}

  ; Lexically normalize slashes, "."/"..", and trailing backslashes for symlink and uninstall checks.
  System::Call 'kernel32::GetFullPathNameW(w "$R8", i ${NSIS_MAX_STRLEN}, w .r0, p 0) i.r1'
  ${If} $1 == 0
  ${OrIf} $1 >= ${NSIS_MAX_STRLEN}
  ${OrIf} $0 == ""
    Goto bad_path
  ${EndIf}
  ${Do}
    StrCpy $1 $0 1 -1
    ${If} $1 == "\"
      StrCpy $0 $0 -1
    ${Else}
      ${Break}
    ${EndIf}
  ${Loop}
  ${GetRoot} "$0" $2
  ${If} $2 == ""
    Goto bad_path
  ${EndIf}
  ${If} $0 == $2
    MessageBox MB_OK|MB_ICONSTOP "Choose a subfolder (for example, D:\Crystal Launcher) rather than a drive or share root." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  StrCpy $INSTDIR "$0"

  ; Allow new folders, registered installs, existing Crystal folders (e.g. portable ZIP), or empty dirs.
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR") i.r0 ?e'
  Pop $3
  ${If} $0 == -1
    ${If} $3 == 2
    ${OrIf} $3 == 3
      Goto allowed
    ${EndIf}
    Goto occupied
  ${EndIf}
  IntOp $4 $0 & 0x410 ; Must be a real directory, never a file or reparse point.
  ${If} $4 != 16
    Goto occupied
  ${EndIf}
  ReadRegStr $0 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $0 != ""
    StrCmp $0 "$INSTDIR" allowed
  ${EndIf}
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\Crystal-Launcher.exe") i.r0'
  ${If} $0 != -1
    IntOp $0 $0 & 0x410
    ${If} $0 == 0
      Goto allowed
    ${EndIf}
  ${EndIf}
  ClearErrors
  FindFirst $1 $2 "$INSTDIR\*.*"
  IfErrors occupied
  ${DoWhile} $2 != ""
    ${If} $2 != "."
    ${AndIf} $2 != ".."
      FindClose $1
      Goto occupied
    ${EndIf}
    ClearErrors
    FindNext $1 $2
    ${If} ${Errors}
      ${Break}
    ${EndIf}
  ${Loop}
  FindClose $1
  Goto allowed

  bad_path:
    MessageBox MB_OK|MB_ICONSTOP "The installation folder must be an absolute directory path." /SD IDOK
    SetErrorLevel 1
    Abort
  occupied:
    MessageBox MB_OK|MB_ICONSTOP "Choose an empty folder or an existing Crystal Launcher folder." /SD IDOK
    SetErrorLevel 1
    Abort
  allowed:
    SetErrorLevel 0
    ClearErrors
FunctionEnd

; Retire any prior v1.3.0-beta.1..3 per-user MSI so users don't keep duplicate ARP entries.
Function RemoveLegacyMsi
  StrCpy $R9 0
  StrCpy $R0 0
  StrCpy $R1 ""
  ${DoWhile} $R0 < 4
    StrCpy $1 ""
    System::Call 'msi::MsiEnumRelatedProductsW(w "${LEGACY_MSI_UPGRADE_CODE}", i 0, i 0, w .r1) i.r0'
    ${If} $0 == 259
      ${Break}
    ${EndIf}
    ${If} $0 != 0
    ${OrIf} $1 == ""
    ${OrIf} $1 == $R1
      StrCpy $R9 1
      ${Break}
    ${EndIf}
    StrCpy $R1 $1
    StrCpy $2 -1
    ClearErrors
    ExecWait '"$SYSDIR\msiexec.exe" /x $1 /qn /norestart' $2
    ${If} ${Errors}
      StrCpy $R9 1
      ${Break}
    ${EndIf}
    ${If} $2 != 0
    ${AndIf} $2 != 1605
      StrCpy $R9 1
      ${Break}
    ${EndIf}
    IntOp $R0 $R0 + 1
  ${Loop}
FunctionEnd

Section "Crystal Launcher"
  Call CheckDestination
  !insertmacro AssertNotRunning "$INSTDIR\Crystal-Launcher.exe" "Crystal Launcher is currently running in this folder. Close it and run setup again."
  StrCpy $1 ""
  System::Call 'msi::MsiEnumRelatedProductsW(w "${LEGACY_MSI_UPGRADE_CODE}", i 0, i 0, w .r1) i.r0'
  ${If} $0 == 0
  ${AndIf} $1 != ""
    !insertmacro AssertNotRunning "$LOCALAPPDATA\Programs\Crystal Launcher\Crystal-Launcher.exe" "An earlier Crystal Launcher instance is currently running. Close it and run setup again."
  ${EndIf}

  Call RemoveLegacyMsi
  ${If} $R9 != 0
    MessageBox MB_OK|MB_ICONSTOP "Could not remove the previous Crystal Launcher MSI installation. Close Crystal Launcher or finish any Windows Installer operation, then try again." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}

  ClearErrors
  SetOutPath "$INSTDIR"
  SetOverwrite on
  SetFileAttributes "$INSTDIR\Crystal-Launcher.exe" NORMAL
  SetFileAttributes "$INSTDIR\README.md" NORMAL
  SetFileAttributes "$INSTDIR\LICENSE" NORMAL
  SetFileAttributes "$INSTDIR\THIRD_PARTY.md" NORMAL
  SetFileAttributes "$INSTDIR\THIRD_PARTY_LICENSES.txt" NORMAL
  SetFileAttributes "$INSTDIR\Uninstall.exe" NORMAL
  ClearErrors
  File "${PACKAGE_DIR}\Crystal-Launcher.exe"
  File "${PACKAGE_DIR}\README.md"
  File "${PACKAGE_DIR}\LICENSE"
  File "${PACKAGE_DIR}\THIRD_PARTY.md"
  File "${PACKAGE_DIR}\THIRD_PARTY_LICENSES.txt"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "Crystal Launcher could not be installed in this folder. Close Crystal Launcher, check folder permissions and free space, then try again." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}

  ; Retire legacy v1.2.9 crystal\pol.exe only when crystal\ is a real directory (never a junction).
  System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\crystal") i.r0'
  ${If} $0 != -1
    IntOp $0 $0 & 0x410
    ${If} $0 == 16
      System::Call 'kernel32::GetFileAttributesW(w "$INSTDIR\crystal\pol.exe") i.r0'
      ${If} $0 != -1
        IntOp $0 $0 & 0x410
        ${If} $0 == 0
          Delete "$INSTDIR\crystal\pol.exe"
          RMDir "$INSTDIR\crystal"
        ${EndIf}
      ${EndIf}
    ${EndIf}
  ${EndIf}

  ClearErrors
  CreateDirectory "$SMPROGRAMS"
  CreateShortcut "$SMPROGRAMS\${SHORTCUT_NAME}.lnk" "$INSTDIR\Crystal-Launcher.exe" "" "$INSTDIR\Crystal-Launcher.exe" 0
  CreateDirectory "$DESKTOP"
  CreateShortcut "$DESKTOP\${SHORTCUT_NAME}.lnk" "$INSTDIR\Crystal-Launcher.exe" "" "$INSTDIR\Crystal-Launcher.exe" 0

  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayName" "Crystal Launcher"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayVersion" "${DISPLAY_VERSION}"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "Publisher" "Crystal Launcher"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\Crystal-Launcher.exe"
  WriteRegStr HKCU "${UNINSTALL_KEY}" "UninstallString" '$\"$INSTDIR\Uninstall.exe$\"'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "QuietUninstallString" '$\"$INSTDIR\Uninstall.exe$\" /S'
  WriteRegStr HKCU "${UNINSTALL_KEY}" "URLInfoAbout" "https://github.com/Offset437/FFXI-Crystal-Launcher"
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINSTALL_KEY}" "NoRepair" 1

  System::Call 'shell32::SHChangeNotify(i 0x1000, i 0x2005, w "$DESKTOP", p 0)'
  System::Call 'shell32::SHChangeNotify(i 0x1000, i 0x2005, w "$SMPROGRAMS", p 0)'
  SetErrorLevel 0
SectionEnd

Function un.onInit
  SetShellVarContext current
  SetRegView 64
  !insertmacro ClaimSetupMutex
FunctionEnd

Section "Uninstall"
  ; Delete only Crystal's own package files; never delete user data or unrelated files.
  ReadRegStr $0 HKCU "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $0 == ""
  ${OrIf} $0 != $INSTDIR
    MessageBox MB_OK|MB_ICONSTOP "Crystal Launcher's registered installation could not be verified. Open Uninstall.exe from its original installation folder." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  ClearErrors
  IfFileExists "$INSTDIR\Crystal-Launcher.exe" 0 launcher_removed
    Delete "$INSTDIR\Crystal-Launcher.exe"
  ${If} ${Errors}
    MessageBox MB_OK|MB_ICONSTOP "Close Crystal Launcher and any running games from this folder, then try uninstalling again." /SD IDOK
    SetErrorLevel 1
    Abort
  ${EndIf}
  launcher_removed:
  Delete "$INSTDIR\README.md"
  Delete "$INSTDIR\LICENSE"
  Delete "$INSTDIR\THIRD_PARTY.md"
  Delete "$INSTDIR\THIRD_PARTY_LICENSES.txt"
  Delete "$SMPROGRAMS\${SHORTCUT_NAME}.lnk"
  Delete "$DESKTOP\${SHORTCUT_NAME}.lnk"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Crystal Launcher"
  DeleteRegValue HKCU "Software\Microsoft\Windows\CurrentVersion\Run" "Crystal Launcher V2"
  ClearErrors
  DeleteRegKey HKCU "${UNINSTALL_KEY}"
  SetOutPath "$TEMP"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  System::Call 'shell32::SHChangeNotify(i 0x1000, i 0x2005, w "$DESKTOP", p 0)'
  System::Call 'shell32::SHChangeNotify(i 0x1000, i 0x2005, w "$SMPROGRAMS", p 0)'
  SetErrorLevel 0
SectionEnd
