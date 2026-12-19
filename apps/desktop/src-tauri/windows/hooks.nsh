; The helper refuses to run as an administrator from a folder others can write (check_install_dir in veilway-windows), so a chosen folder is replaced by Program Files.
!macro NSIS_HOOK_PREINSTALL
  ${If} $INSTDIR != "$PROGRAMFILES64\${PRODUCTNAME}"
    ${If} $PassiveMode != 1
      MessageBox MB_OK|MB_ICONINFORMATION "${PRODUCTNAME} runs with administrator rights, so it installs in $PROGRAMFILES64\${PRODUCTNAME}, where only administrators can change it." /SD IDOK
    ${EndIf}
    StrCpy $INSTDIR "$PROGRAMFILES64\${PRODUCTNAME}"
    SetOutPath $INSTDIR
  ${EndIf}
!macroend

; The kill switch is made of firewall filters that outlive the program and a restart, so the program takes them out before it is deleted. An update keeps the program, which can do it later.
!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
  ${AndIf} ${FileExists} "$INSTDIR\${MAINBINARYNAME}.exe"
    veilway_cleanup:
    DetailPrint "Disconnecting and removing the kill switch"
    ClearErrors
    ExecWait '"$INSTDIR\${MAINBINARYNAME}.exe" --cleanup' $R0
    ${If} ${Errors}
      StrCpy $R0 1
    ${EndIf}
    ${If} $R0 <> 0
      MessageBox MB_ABORTRETRYIGNORE|MB_ICONEXCLAMATION "The kill switch of ${PRODUCTNAME} could not be removed. If you uninstall now, your internet may stay blocked.$\r$\n$\r$\nRetry: try again.$\r$\nAbort: keep ${PRODUCTNAME}, then open it and press Unblock internet.$\r$\nIgnore: uninstall anyway." /SD IDABORT IDRETRY veilway_cleanup IDIGNORE veilway_cleaned
      Abort "The kill switch could not be removed."
    ${EndIf}
    veilway_cleaned:
  ${EndIf}
!macroend
