#!/bin/sh
# Remove ITCenteral from Linux or macOS (server installs, the desktop app's data and the open firewall port).
#   sudo sh scripts/uninstall.sh                 remove the service and firewall rule, KEEP your data
#   sudo sh scripts/uninstall.sh --purge-data    also delete ALL data (database, users, credentials, keys, certificates,
#                                                backups held here, uploads, logs, settings): the next install starts from scratch
#   add --yes to skip the confirmation question
set -u
PURGE=0; YES=0
for a in "$@"; do case "$a" in --purge-data) PURGE=1;; --yes|-y) YES=1;; *) echo "unknown option: $a" >&2; exit 2;; esac; done
[ "$(id -u)" -eq 0 ] || { echo "Run this with sudo." >&2; exit 1; }
if [ "$PURGE" -eq 1 ] && [ "$YES" -ne 1 ]; then
  printf 'Delete ALL ITCenteral data? This cannot be undone. Type DELETE to continue: '
  read -r ans; [ "$ans" = "DELETE" ] || { echo "Cancelled."; exit 1; }
fi
PORT=8787
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now itcenteral >/dev/null 2>&1 || true
  rm -f /etc/systemd/system/itcenteral.service; systemctl daemon-reload >/dev/null 2>&1 || true
fi
if [ -f /Library/LaunchDaemons/com.itcenteral.server.plist ]; then
  launchctl unload /Library/LaunchDaemons/com.itcenteral.server.plist >/dev/null 2>&1 || true
  rm -f /Library/LaunchDaemons/com.itcenteral.server.plist
fi
command -v ufw >/dev/null 2>&1 && ufw delete allow $PORT/tcp >/dev/null 2>&1 || true
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-port=$PORT/tcp >/dev/null 2>&1 || true; firewall-cmd --reload >/dev/null 2>&1 || true
fi
echo "Service and firewall rule removed."
if [ "$PURGE" -eq 1 ]; then
  for d in /var/lib/itcenteral /opt/itcenteral/data /root/.itcenteral /root/.config/ITCenteral /var/root/.itcenteral "/var/root/Library/Application Support/ITCenteral"; do
    [ -e "$d" ] && find "$d" -delete 2>/dev/null && echo "deleted $d"
  done
  for h in /home/* /Users/*; do
    for d in "$h/.itcenteral" "$h/.config/ITCenteral" "$h/Library/Application Support/ITCenteral"; do
      [ -e "$d" ] && find "$d" -delete 2>/dev/null && echo "deleted $d"
    done
  done
  echo "All ITCenteral data deleted. A new install starts from scratch."
else
  echo "Your data was kept. Re-run with --purge-data to delete it too."
fi
