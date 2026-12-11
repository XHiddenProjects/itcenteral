#!/bin/sh
PORT=8787
command -v ufw >/dev/null 2>&1 && ufw delete allow $PORT/tcp >/dev/null 2>&1 || true
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-port=$PORT/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
# "apt remove" keeps your data (database, keys, backups). "apt purge" deletes it so a later install starts from scratch.
if [ "$1" = "purge" ]; then
  for h in /root /home/*; do
    [ -d "$h/.config/ITCenteral" ] && find "$h/.config/ITCenteral" -delete 2>/dev/null
    [ -d "$h/.itcenteral" ] && find "$h/.itcenteral" -delete 2>/dev/null
  done
fi
exit 0
