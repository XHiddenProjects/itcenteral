; Opens the ITCenteral port in Windows Firewall. Existing rules are removed first so re-installing / updating never errors or duplicates.
!macro customInstall
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ITCenteral (TCP 8787)"'
  Pop $0
  nsExec::Exec 'netsh advfirewall firewall add rule name="ITCenteral (TCP 8787)" dir=in action=allow protocol=TCP localport=8787 profile=private,domain'
  Pop $0
!macroend
!macro customUnInstall
  nsExec::Exec 'netsh advfirewall firewall delete rule name="ITCenteral (TCP 8787)"'
  Pop $0
  ; Updates run the old uninstaller silently: they must never touch the data. Only a real, interactive uninstall asks.
  Push $R0
  ${ifNot} ${isUpdated}
  ${ifNot} ${Silent}
    MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "Also delete ALL ITCenteral data?$\r$\n$\r$\nThis removes the database, users, saved credentials, encryption keys, certificates, backups held on this computer, uploaded installers, logs and settings, so a later install starts completely from scratch. This cannot be undone.$\r$\n$\r$\nChoose No to keep your data for a future install." IDNO keepData
      SetShellVarContext current
      RMDir /r "$APPDATA\ITCenteral"
      RMDir /r "$LOCALAPPDATA\ITCenteral"
      ReadEnvStr $R0 USERPROFILE
      ${If} $R0 != ""
        RMDir /r "$R0\.itcenteral"
      ${EndIf}
      SetShellVarContext all
      RMDir /r "$APPDATA\ITCenteral"
      ReadEnvStr $R0 ProgramData
      ${If} $R0 != ""
        RMDir /r "$R0\ITCenteral"
      ${EndIf}
    keepData:
  ${endIf}
  ${endIf}
  Pop $R0
!macroend
