#!/bin/sh
PORT=8787
command -v ufw >/dev/null 2>&1 && ufw delete allow ${PORT}/tcp >/dev/null 2>&1 || true
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-port=${PORT}/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
exit 0
