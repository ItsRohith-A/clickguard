; ClickGuard NSIS hooks (Tauri 2 `bundle.windows.nsis.installerHooks`).
;
; Before uninstalling, undo ClickGuard's changes to Windows (hardening, PATH, protocol
; handler, shell hook, decoys, canaries; firewall rules and tripwire need admin). Data is
; kept: deleting it stays the uninstaller's own "delete app data" choice.
;
; Skipped during an update: Tauri runs the old uninstaller with /UPDATE ($UpdateMode = 1)
; before installing a new version, and an update must not switch protection off.
!include LogicLib.nsh

!macro NSIS_HOOK_PREUNINSTALL
  ${If} $UpdateMode <> 1
    ${If} ${FileExists} "$INSTDIR\ClickGuard.exe"
      nsExec::ExecToLog '"$INSTDIR\ClickGuard.exe" --uninstall-cleanup'
      Pop $0
    ${ElseIf} ${FileExists} "$INSTDIR\clickguard-app.exe"
      nsExec::ExecToLog '"$INSTDIR\clickguard-app.exe" --uninstall-cleanup'
      Pop $0
    ${EndIf}
  ${EndIf}
!macroend
