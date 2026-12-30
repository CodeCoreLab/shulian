Unicode true
!include "MUI2.nsh"
!include "FileFunc.nsh"
!include "LogicLib.nsh"
!include "x64.nsh"
!ifdef CONFIG_NSH
  !include "${CONFIG_NSH}"
!endif
!ifndef APP_ID
  !error "APP_ID required"
!endif
!ifndef APP_NAME
  !error "APP_NAME required"
!endif
!ifndef APP_VERSION
  !error "APP_VERSION required"
!endif
!ifndef PAYLOAD_DIR
  !error "PAYLOAD_DIR required"
!endif
!ifndef SETUP_NAME
  !define SETUP_NAME "${APP_ID}-${APP_VERSION}-setup"
!endif
!ifndef APP_ICON
  !define APP_ICON "shulian.exe"
!endif

; 安装器窗口标题/任务栏/下载文件属性显示品牌名；安装目录与注册表键仍用 ASCII 的 APP_ID
Name "${APP_NAME}"
BrandingText "${APP_NAME} ${APP_VERSION}"
!ifdef OUT_FILE
  OutFile "${OUT_FILE}"
!else
  OutFile "${SETUP_NAME}.exe"
!endif
InstallDir "$LOCALAPPDATA\StarCodeDev\${APP_ID}"
InstallDirRegKey HKCU "Software\StarCodeDev\${APP_ID}" "InstallDir"
!ifdef REQUEST_EXEC_LEVEL
  RequestExecutionLevel ${REQUEST_EXEC_LEVEL}
!else
  RequestExecutionLevel user
!endif
ShowInstDetails show
AutoCloseWindow true
SetCompressor lzma
VIProductVersion "${APP_VERSION}.0"
VIAddVersionKey "ProductName" "${APP_NAME}"
VIAddVersionKey "ProductVersion" "${APP_VERSION}"
VIAddVersionKey "FileDescription" "${APP_NAME} Installer"
VIAddVersionKey "LegalCopyright" "StarCodeDev"
VIAddVersionKey "FileVersion" "${APP_VERSION}"

!ifdef SETUP_ICON
  !define MUI_ICON "${SETUP_ICON}"
  !define MUI_UNICON "${SETUP_ICON}"
  !define UninstallIcon "${SETUP_ICON}"
!endif

!insertmacro MUI_PAGE_INSTFILES
!insertmacro MUI_LANGUAGE "SimpChinese"

; payload-manifest.txt 为 LF 换行（安装时也会重新写成 LF），逐行删除上一版装过的文件。
; 兼容 CRLF：先用 StrCpy 两个参数不带 -1 读整行（FileRead 已剥离换行），再手动剥掉尾部 \r。
!macro DeleteListedFiles
  ${If} ${FileExists} "$INSTDIR\payload-manifest.txt"
    FileOpen $0 "$INSTDIR\payload-manifest.txt" r
    ${Do}
      ClearErrors
      FileRead $0 $1
      ${If} ${Errors}
        ${ExitDo}
      ${EndIf}
      ; 去尾部 CR/LF（若存在）
      ${Do}
        StrCpy $2 $1 1 -1
        ${If} $2 == "$\r"
        ${OrIf} $2 == "$\n"
          StrCpy $1 $1 -1
        ${Else}
          ${ExitDo}
        ${EndIf}
      ${Loop}
      ${If} $1 != ""
        Delete "$INSTDIR\$1"
      ${EndIf}
    ${Loop}
    FileClose $0
  ${EndIf}
!macroend

Section "Install"
  SetShellVarContext current
  !insertmacro DeleteListedFiles
  SetOutPath "$INSTDIR"
  SetOverwrite on
  File /r "${PAYLOAD_DIR}\*"
  WriteRegStr HKCU "Software\StarCodeDev\${APP_ID}" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "Software\StarCodeDev\${APP_ID}" "Version" "${APP_VERSION}"
  WriteUninstaller "$INSTDIR\Uninstall.exe"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "DisplayName" "${APP_NAME}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "DisplayVersion" "${APP_VERSION}"
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "QuietUninstallString" '"$INSTDIR\Uninstall.exe" /S'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "DisplayIcon" '"$INSTDIR\${APP_ICON}"'
  WriteRegStr HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}" "InstallLocation" "$INSTDIR"
  CreateDirectory "$SMPROGRAMS\StarCodeDev"
  !ifndef NO_SHORTCUTS
    ; 快捷方式指向更新器（更新器负责拉起主程序 + 后台检查更新，与原版一致）
    CreateShortcut "$SMPROGRAMS\StarCodeDev\${APP_NAME}.lnk" "$INSTDIR\StarCodeDevUpdater.exe" "" "$INSTDIR\${APP_ICON}" 0
    CreateShortcut "$DESKTOP\${APP_NAME}.lnk" "$INSTDIR\StarCodeDevUpdater.exe" "" "$INSTDIR\${APP_ICON}" 0
  !endif
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  !insertmacro DeleteListedFiles
  Delete "$INSTDIR\payload-manifest.txt"
  !ifndef NO_SHORTCUTS
    Delete "$SMPROGRAMS\StarCodeDev\${APP_NAME}.lnk"
    Delete "$DESKTOP\${APP_NAME}.lnk"
  !endif
  DeleteRegKey HKCU "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APP_ID}"
  DeleteRegKey HKCU "Software\StarCodeDev\${APP_ID}"
  Delete "$INSTDIR\Uninstall.exe"
  ; 用户数据文件（data.db、data.db.bak 等）一律保留。
  RMDir "$INSTDIR"
SectionEnd
