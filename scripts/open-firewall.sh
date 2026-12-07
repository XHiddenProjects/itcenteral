#!/bin/sh
# Open TCP 8787 for ITCenteral. Safe to run repeatedly; does nothing if no supported firewall is active.
PORT=8787
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
  ufw delete allow ${PORT}/tcp >/dev/null 2>&1 || true
  ufw allow ${PORT}/tcp comment 'ITCenteral' >/dev/null 2>&1 || true
fi
if command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-port=${PORT}/tcp >/dev/null 2>&1 || true
  firewall-cmd --permanent --add-port=${PORT}/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi
exit 0
