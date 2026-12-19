; Assemble with package.py. Each uninstall entry comes from the staged payload.
Target amd64-unicode
Unicode true
ManifestSupportedOS all
RequestExecutionLevel admin
SetCompressor /SOLID zlib
!include "MUI2.nsh"
!include "LogicLib.nsh"
!include "WinVer.nsh"

!define NAME "СтомаСтраж"
!define PRODUCT "StomaStrazh"
!define UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\StomaStrazh"
!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define RUN_COMMAND '"$INSTDIR\StomaStrazh.exe" --tray'
!define MUI_ICON "${APPICON}"
!define MUI_UNICON "${APPICON}"
!define MUI_ABORTWARNING
!define MUI_FINISHPAGE_TEXT "СтомаСтраж установлен. Откройте приложение через меню «Пуск». В настройках можно включить запуск при входе в Windows."

Name "${NAME}"
OutFile "${OUTPUT}"
InstallDir "$PROGRAMFILES64\StomaStrazh"
BrandingText "СтомаСтраж ${VERSION}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "${NAME}"
VIAddVersionKey "FileDescription" "Установка СтомаСтраж для Windows x64"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "Разработчики СтомаСтраж"

!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "Russian"

Var PreviousDir

Function .onInit
  SetShellVarContext all
  SetRegView 64
  ${IfNot} ${AtLeastWin10}
    MessageBox MB_ICONSTOP "Для установки требуется Windows 10 или 11 x64." /SD IDOK
    Abort
  ${EndIf}
  ReadRegStr $PreviousDir HKLM "${UNINSTALL_KEY}" "InstallLocation"
  ${If} $PreviousDir != ""
    StrCpy $INSTDIR $PreviousDir
  ${EndIf}
FunctionEnd

; A running executable is mapped as read-only by Windows. Refuse changes
; before touching the payload, including when its window is in the tray.
!macro RequireClosed
  ${If} ${FileExists} "$INSTDIR\StomaStrazh.exe"
    ClearErrors
    FileOpen $0 "$INSTDIR\StomaStrazh.exe" a
    ${If} ${Errors}
      MessageBox MB_ICONSTOP "Закройте СтомаСтраж через меню значка в области уведомлений и повторите попытку." /SD IDOK
      Abort
    ${EndIf}
    FileClose $0
  ${EndIf}
!macroend

Section "Приложение и локальные базы" Core
  SectionIn RO
  ${If} $PreviousDir != ""
  ${AndIf} $PreviousDir != $INSTDIR
    MessageBox MB_ICONSTOP "Чтобы изменить каталог, сначала удалите установленную версию через параметры Windows." /SD IDOK
    Abort
  ${EndIf}
  ${If} $INSTDIR != $PreviousDir
    FindFirst $0 $1 "$INSTDIR\*"
    ${DoWhile} $1 != ""
      ${If} $1 != "."
      ${AndIf} $1 != ".."
        FindClose $0
        MessageBox MB_ICONSTOP "Для установки выберите пустой каталог." /SD IDOK
        Abort
      ${EndIf}
      FindNext $0 $1
    ${Loop}
    FindClose $0
  ${EndIf}
  !insertmacro RequireClosed
  SetOutPath "$INSTDIR"
  File /r "${PAYLOAD}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  CreateShortcut "$SMPROGRAMS\СтомаСтраж.lnk" "$INSTDIR\StomaStrazh.exe"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayName" "${NAME}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "DisplayIcon" "$INSTDIR\StomaStrazh.exe"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKLM "${UNINSTALL_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKLM "${UNINSTALL_KEY}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "EstimatedSize" ${SIZE_KB}
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoModify" 1
  WriteRegDWORD HKLM "${UNINSTALL_KEY}" "NoRepair" 1
SectionEnd

Section "Ярлык на рабочем столе" Desktop
  CreateShortcut "$DESKTOP\СтомаСтраж.lnk" "$INSTDIR\StomaStrazh.exe"
SectionEnd

!insertmacro MUI_FUNCTION_DESCRIPTION_BEGIN
  !insertmacro MUI_DESCRIPTION_TEXT ${Core} "Сканер, графический интерфейс, библиотеки и базы сигнатур для автономной проверки."
  !insertmacro MUI_DESCRIPTION_TEXT ${Desktop} "Открывать приложение с рабочего стола."
!insertmacro MUI_FUNCTION_DESCRIPTION_END

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  !insertmacro RequireClosed
  ReadRegStr $0 HKCU "${RUN_KEY}" "${PRODUCT}"
  ${If} $0 == '${RUN_COMMAND}'
    DeleteRegValue HKCU "${RUN_KEY}" "${PRODUCT}"
  ${EndIf}
  Delete "$SMPROGRAMS\СтомаСтраж.lnk"
  Delete "$DESKTOP\СтомаСтраж.lnk"
  !include "${MANIFEST}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
SectionEnd
