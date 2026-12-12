#!/bin/sh
# ITCenteral agent for Linux and macOS (POSIX sh; needs only curl and base64).
# It polls the server over HTTPS, runs the jobs an administrator queued, and posts the output back. It never listens on a port.
AGENT_VERSION="__VERSION__"
CONF="${ITC_CONF:-/etc/itcenteral/agent.conf}"
[ -r "$CONF" ] || { echo "ITCenteral agent: missing $CONF" >&2; exit 2; }
. "$CONF"
API="$ITC_SERVER/api/agent"
TMP="${TMPDIR:-/tmp}/itcagent.$$"
umask 077
LOG="$(cd "$(dirname "$0")" 2>/dev/null && pwd)/agent.log"   # a small diagnostic log next to the agent (kept under 200 KB, readable by root only)
log() {
  [ -f "$LOG" ] && [ "$(wc -c < "$LOG" 2>/dev/null || echo 0)" -gt 200000 ] && mv -f "$LOG" "$LOG.old" 2>/dev/null
  printf '%s %s\n' "$(date '+%Y-%m-%dT%H:%M:%S')" "$*" >> "$LOG" 2>/dev/null
}
mkdir -p "$TMP" || exit 2
cpid=
trap 'rm -rf "$TMP"' EXIT
trap '[ -n "$cpid" ] && kill "$cpid" 2>/dev/null; exit 0' INT TERM

CURL="curl -sS --connect-timeout 15"
if [ -n "$ITC_PIN" ]; then CURL="$CURL -k --pinnedpubkey sha256//$ITC_PIN"; fi

if printf 'QQ==' | base64 -d >/dev/null 2>&1; then B64D="base64 -d"
elif printf 'QQ==' | base64 -D >/dev/null 2>&1; then B64D="base64 -D"
else B64D="openssl base64 -d -A"; fi

JOBSH=sh; command -v bash >/dev/null 2>&1 && JOBSH=bash   # job scripts may use bash features

status() {
  _os=$(uname -s)
  _h=$(hostname 2>/dev/null || uname -n)
  _arch=$(uname -m)
  if [ "$_os" = Darwin ]; then
    _osn=macos; _osv="macOS $(sw_vers -productVersion 2>/dev/null)"
    _if=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
    _ip=$(ipconfig getifaddr "${_if:-en0}" 2>/dev/null)
    _mac=$(ifconfig "${_if:-en0}" 2>/dev/null | awk '/ether /{print $2; exit}')
    _up=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p'); [ -n "$_up" ] && _up=$(( $(date +%s) - _up ))
  else
    _osn=linux
    _osv=$(sed -n 's/^PRETTY_NAME=//p' /etc/os-release 2>/dev/null | tr -d '"'); [ -n "$_osv" ] || _osv=$(uname -sr)
    _ip=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src"){print $(i+1); exit}}')
    _if=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}')
    _mac=$(cat "/sys/class/net/$_if/address" 2>/dev/null)
    _up=$(cut -d. -f1 /proc/uptime 2>/dev/null)
  fi
  printf 'hostname=%s\nos=%s\nos_version=%s\narch=%s\nip=%s\nmac=%s\nuptime=%s\nagent=%s\nuid=%s\n' \
    "$_h" "$_osn" "$_osv" "$_arch" "$_ip" "$_mac" "$_up" "$AGENT_VERSION" "$ITC_UID"
}

enroll() {
  [ -n "$ITC_ENROLL" ] || { echo "No enrolment key in $CONF" >&2; return 1; }
  { status; printf 'token=%s\n' "$ITC_ENROLL"; } | $CURL -m 60 -o "$TMP/enroll" -w '%{http_code}' --data-binary @- "$API/enroll" > "$TMP/code" 2>"$TMP/cerr"
  code=$(cat "$TMP/code")
  if [ "$code" != 200 ]; then echo "Enrolment failed (HTTP ${code:-none}): $(head -c 300 "$TMP/enroll" 2>/dev/null) $(cat "$TMP/cerr")" >&2; return 1; fi
  tok=$(sed -n 's/^token=//p' "$TMP/enroll")
  [ -n "$tok" ] || { echo "Enrolment reply had no token" >&2; return 1; }
  grep -v '^ITC_TOKEN=\|^ITC_ENROLL=' "$CONF" > "$TMP/conf"
  { cat "$TMP/conf"; printf 'ITC_TOKEN="%s"\n' "$tok"; } > "$CONF.new" && mv "$CONF.new" "$CONF" && chmod 600 "$CONF"
  echo "Enrolled as device $(sed -n 's/^device=//p' "$TMP/enroll")"
}

if [ "$1" = "--enroll" ]; then enroll; _r=$?; log "enrolment $([ $_r = 0 ] && echo succeeded || echo failed)"; exit $_r; fi
[ -n "$ITC_TOKEN" ] || { echo "ITCenteral agent: not enrolled (run with --enroll)" >&2; log "not enrolled"; exit 2; }
log "agent $AGENT_VERSION starting"

uninstall() {
  if [ "$(uname -s)" = Darwin ]; then
    launchctl unload /Library/LaunchDaemons/com.itcenteral.agent.plist 2>/dev/null
    rm -rf /Library/LaunchDaemons/com.itcenteral.agent.plist /usr/local/itcenteral /etc/itcenteral
  else
    systemctl disable --now itcenteral-agent 2>/dev/null
    rm -rf /etc/systemd/system/itcenteral-agent.service /opt/itcenteral /etc/itcenteral
    systemctl daemon-reload 2>/dev/null
  fi
  exit 0
}

self_update() {
  log "updating the agent"
  _k=linux; [ "$(uname -s)" = Darwin ] && _k=macos
  code=$($CURL -m 120 -o "$TMP/new" -w '%{http_code}' -H "Authorization: Bearer $ITC_TOKEN" "$API/update/$_k")
  if [ "$code" = 200 ] && head -n 3 "$TMP/new" | grep -q 'ITCenteral agent'; then
    cp "$TMP/new" "$0.new" && chmod 755 "$0.new" && mv "$0.new" "$0" && { rm -rf "$TMP"; exec sh "$0"; }
  fi
  return 1
}

run_job() {   # $1 = job id, $2 = timeout seconds
  log "job $1 started (limit $2 s)"
  export ITC_SERVER ITC_TOKEN ITC_PIN; ITC_JOB="$1"; export ITC_JOB   # backup and restore scripts upload / download through these
  $JOBSH "$TMP/job.sh" >"$TMP/out" 2>"$TMP/err" </dev/null &
  pid=$!
  ( sleep "$2"; touch "$TMP/timedout"; kill -9 "$pid" 2>/dev/null ) >/dev/null 2>&1 &
  wd=$!
  while kill -0 "$pid" 2>/dev/null; do   # tell the server every 15 s that the job is still running
    i=0; while [ "$i" -lt 15 ] && kill -0 "$pid" 2>/dev/null; do sleep 1; i=$((i + 1)); done
    kill -0 "$pid" 2>/dev/null && tail -c 4000 "$TMP/out" 2>/dev/null | $CURL -m 10 -o /dev/null -X POST -H "Authorization: Bearer $ITC_TOKEN" --data-binary @- "$API/beat/$1" >/dev/null 2>&1
  done
  wait "$pid"; rc=$?
  kill "$wd" 2>/dev/null
  [ -e "$TMP/timedout" ] && { rc=124; rm -f "$TMP/timedout"; }
  log "job $1 finished with exit code $rc"
  { tail -c 1000000 "$TMP/out"; printf '\n-----ITC-STDERR-----\n'; tail -c 200000 "$TMP/err"; } > "$TMP/result"
  for t in 1 2 3 4; do   # a lost result would make a finished job look failed, so retry
    $CURL -m 120 -f -o /dev/null -X POST -H "Authorization: Bearer $ITC_TOKEN" --data-binary @"$TMP/result" "$API/result/$1?rc=$rc" && break
    sleep $((t * 5))
  done
}

fails=0
while :; do
  rm -f "$TMP/job" "$TMP/out" "$TMP/err" "$TMP/result"
  status | $CURL -m 50 -o "$TMP/job" -w '%{http_code}' -H "Authorization: Bearer $ITC_TOKEN" -H "X-Agent-Version: $AGENT_VERSION" --data-binary @- "$API/poll?wait=20" >"$TMP/code" 2>"$TMP/cerr" &
  cpid=$!; wait "$cpid"; cpid=; code=$(cat "$TMP/code" 2>/dev/null)
  case "$code" in
    200)
      fails=0
      job=$(sed -n 's/^job=//p' "$TMP/job" | head -n 1)
      kind=$(sed -n 's/^kind=//p' "$TMP/job" | head -n 1)
      to=$(sed -n 's/^timeout=//p' "$TMP/job" | head -n 1)
      sed '1,/^---$/d' "$TMP/job" | $B64D > "$TMP/job.sh" 2>/dev/null
      case "$kind" in
        update) $CURL -m 10 -o /dev/null -X POST -H "Authorization: Bearer $ITC_TOKEN" --data-binary 'updating' "$API/result/$job?rc=0"; self_update ;;
        uninstall) $CURL -m 10 -o /dev/null -X POST -H "Authorization: Bearer $ITC_TOKEN" --data-binary 'removing agent' "$API/result/$job?rc=0"; uninstall ;;
        *) run_job "$job" "${to:-300}" ;;
      esac ;;
    204) [ "$fails" -gt 0 ] && log "connection to the server restored"; fails=0 ;;
    401|403) [ "$fails" -eq 0 ] && log "the server refused this agent (token revoked or the server was reset): reinstall the agent from the Agents page"; fails=1; sleep 60 ;;
    *) [ "$fails" -eq 0 ] && log "cannot reach the server (HTTP ${code:-none}) $(head -c 200 "$TMP/cerr" 2>/dev/null)"; fails=$((fails + 1)); [ "$fails" -gt 6 ] && fails=6; sleep $((fails * 10)) ;;
  esac
done
