; SPDX-License-Identifier: MIT
Unicode True
!include "MUI2.nsh"
!include "x64.nsh"
!include "WinVer.nsh"

Name "PIA AmneziaWG Finder"
OutFile "..\dist\PIA-AmneziaWG-Finder-Setup.exe"
RequestExecutionLevel admin
InstallDir "$PROGRAMFILES64\PIA AmneziaWG Finder"
SetCompressor /SOLID lzma
CRCCheck force
VIProductVersion "0.1.0.0"
VIAddVersionKey "ProductName" "PIA AmneziaWG Finder"
VIAddVersionKey "LegalCopyright" "Based on AmneziaWG for Windows and WireGuard (see included licenses)"
VIAddVersionKey "FileDescription" "PIA AmneziaWG Finder Setup (Windows x64)"
VIAddVersionKey "FileVersion" "0.1.0"
VIAddVersionKey "ProductVersion" "0.1.0"
VIAddVersionKey "OriginalFilename" "PIA-AmneziaWG-Finder-Setup.exe"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_LANGUAGE "English"

Function .onInit
    ${IfNot} ${IsNativeAMD64}
        MessageBox MB_ICONSTOP "This package requires a native x64 (Intel or AMD) Windows PC. It does not support Windows on Arm."
        Abort
    ${EndIf}
    ${IfNot} ${AtLeastWin10}
        MessageBox MB_ICONSTOP "This package requires Windows 10 or later."
        Abort
    ${EndIf}
    SetRegView 64
    SetShellVarContext all
    StrCpy $INSTDIR "$PROGRAMFILES64\PIA AmneziaWG Finder"
FunctionEnd

; Called only underneath the fixed Program Files path.
; $0 holds the path. Refuse a reparse point rather than following it elevated.
Function RefuseReparsePoint
    System::Call 'kernel32::GetFileAttributesW(w r0)i.r1'
    IntCmp $1 -1 ok
    IntOp $1 $1 & 0x400
    IntCmp $1 0 ok
    MessageBox MB_ICONSTOP "Setup found a link at the installation path and will not replace it."
    Abort
    ok:
FunctionEnd

; Do not force-stop Finder or any service: test write access and sharing by opening
; existing application binaries with no sharing, then immediately close the handle.
Function CheckClosed
    IfFileExists "$0" 0 ok
    System::Call 'kernel32::CreateFileW(w r0, i 0x40000000, i 0, p 0, i 3, i 0x80, p 0)p.r2'
    StrCmp $2 -1 running closed
    closed:
        System::Call 'kernel32::CloseHandle(p r2)i.r1'
        Goto ok
    running:
        MessageBox MB_ICONSTOP "Finder files are in use or cannot be replaced. Disconnect and quit Finder from the system tray, then run Setup again."
        Abort
    ok:
FunctionEnd

Section "Finder"
    StrCpy $INSTDIR "$PROGRAMFILES64\PIA AmneziaWG Finder"
    StrCpy $0 "$INSTDIR"
    Call RefuseReparsePoint
    StrCpy $0 "$INSTDIR\PIA-AmneziaWG-Finder.exe"
    Call RefuseReparsePoint
    Call CheckClosed
    StrCpy $0 "$INSTDIR\wintun.dll"
    Call RefuseReparsePoint
    Call CheckClosed
    StrCpy $0 "$INSTDIR\README.md"
    Call RefuseReparsePoint
    StrCpy $0 "$INSTDIR\COPYING"
    Call RefuseReparsePoint
    StrCpy $0 "$INSTDIR\WINTUN-LICENSE.txt"
    Call RefuseReparsePoint
    StrCpy $0 "$INSTDIR\THIRD-PARTY-NOTICES.txt"
    Call RefuseReparsePoint
    StrCpy $0 "$INSTDIR\BUILD-VERIFICATION.md"
    Call RefuseReparsePoint

    SetOutPath "$INSTDIR"
    SetOverwrite on
    ClearErrors
    File "..\dist\finder\PIA-AmneziaWG-Finder.exe"
    File "..\dist\finder\wintun.dll"
    File "..\dist\finder\README.md"
    File "..\dist\finder\COPYING"
    File "..\dist\finder\WINTUN-LICENSE.txt"
    File "..\dist\finder\THIRD-PARTY-NOTICES.txt"
    File "..\dist\finder\BUILD-VERIFICATION.md"
    IfErrors install_error
    CreateShortCut "$SMPROGRAMS\PIA AmneziaWG Finder.lnk" "$INSTDIR\PIA-AmneziaWG-Finder.exe"
    IfErrors install_error
    Goto done
    install_error:
        MessageBox MB_ICONSTOP "Installation could not finish. Close Finder and try again."
        Abort
    done:
SectionEnd
