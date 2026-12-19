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
!define MUI_WELCOMEPAGE_TITLE "Установка СтомаСтраж"
!define MUI_WELCOMEPAGE_TEXT "Мастер установит СтомаСтраж и локальные базы сигнатур.$\r$\n$\r$\nЕсли программа уже запущена, выберите «Завершить работу» в меню значка рядом с часами.$\r$\n$\r$\nНажмите «Далее», чтобы продолжить."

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
!define MUI_COMPONENTSPAGE_NODESC
!define MUI_PAGE_HEADER_TEXT "Ярлык на рабочем столе"
!define MUI_PAGE_HEADER_SUBTEXT "Выберите параметры установки СтомаСтраж."
!define MUI_COMPONENTSPAGE_TEXT_COMPLIST "Компоненты"
!define MUI_COMPONENTSPAGE_TEXT_TOP "Ярлык в меню «Пуск» будет создан автоматически. Оставьте галочку, чтобы добавить ярлык на рабочий стол всех пользователей."
!insertmacro MUI_PAGE_COMPONENTS
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "СтомаСтраж установлен"
!define MUI_FINISHPAGE_TEXT "Выберите «СтомаСтраж» в меню «Пуск» или откройте StomaStrazh.exe в папке$\r$\n$INSTDIR"
!define MUI_FINISHPAGE_RUN
!define MUI_FINISHPAGE_RUN_TEXT "Показать программу в папке"
!define MUI_FINISHPAGE_RUN_FUNCTION ShowInstalledFile
!insertmacro MUI_PAGE_FINISH
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES
!define MUI_FINISHPAGE_TITLE "СтомаСтраж удалён"
!insertmacro MUI_UNPAGE_FINISH
!insertmacro MUI_LANGUAGE "Russian"

Var PreviousDir

; Do not launch the scanner with the elevated installer token.
Function ShowInstalledFile
  Exec '"$WINDIR\explorer.exe" /select,"$INSTDIR\StomaStrazh.exe"'
FunctionEnd

; The 1.0.0 Windows builder interpreted the UTF-8 product name as CP1252.
; Only remove the two fixed names when upgrading that specific build.
Function RemoveLegacyLinks
  ${If} $PreviousDir == $INSTDIR
    ReadRegStr $0 HKLM "${UNINSTALL_KEY}" "DisplayVersion"
    ReadRegStr $1 HKLM "${UNINSTALL_KEY}" "DisplayName"
    ${If} $0 == "1.0.0"
    ${AndIf} $1 == "Ð¡Ñ‚Ð¾Ð¼Ð°Ð¡Ñ‚Ñ€Ð°Ð¶"
      Delete "$SMPROGRAMS\$1.lnk"
      Delete "$DESKTOP\$1.lnk"
    ${EndIf}
  ${EndIf}
FunctionEnd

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
  ClearErrors
  CreateShortcut "$SMPROGRAMS\${NAME}.lnk" "$INSTDIR\StomaStrazh.exe"
  ${If} ${Errors}
    MessageBox MB_ICONEXCLAMATION "Не удалось создать ярлык в меню «Пуск». Откройте $INSTDIR\StomaStrazh.exe." /SD IDOK
  ${Else}
    Call RemoveLegacyLinks
  ${EndIf}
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

Section "Создать ярлык на рабочем столе" Desktop
  ClearErrors
  CreateShortcut "$DESKTOP\${NAME}.lnk" "$INSTDIR\StomaStrazh.exe"
  ${If} ${Errors}
    MessageBox MB_ICONEXCLAMATION "Не удалось создать ярлык на рабочем столе. Откройте $INSTDIR\StomaStrazh.exe." /SD IDOK
  ${EndIf}
SectionEnd

Section "Uninstall"
  SetShellVarContext all
  SetRegView 64
  !insertmacro RequireClosed
  ReadRegStr $0 HKCU "${RUN_KEY}" "${PRODUCT}"
  ${If} $0 == '${RUN_COMMAND}'
    DeleteRegValue HKCU "${RUN_KEY}" "${PRODUCT}"
  ${EndIf}
  Delete "$SMPROGRAMS\${NAME}.lnk"
  Delete "$DESKTOP\${NAME}.lnk"
  !include "${MANIFEST}"
  Delete "$INSTDIR\Uninstall.exe"
  RMDir "$INSTDIR"
  DeleteRegKey HKLM "${UNINSTALL_KEY}"
SectionEnd
