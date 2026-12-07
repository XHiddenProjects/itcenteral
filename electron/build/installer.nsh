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
!macroend
