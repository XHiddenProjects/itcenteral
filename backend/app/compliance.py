"""Hardening baseline (CIS-inspired) evaluated against collected security facts, with optional remediation."""
import json
import logging
import time

from . import db

logger = logging.getLogger("itcenteral.compliance")

# Each check: id -> (os_family, title, severity, evaluator(info, sec) -> (result, detail), remediation or None)
# result is "pass" | "fail" | "unknown"


def _b(v):
    return "unknown" if v is None else ("pass" if v else "fail")


def _win_fw(i, s):
    fw = s.get("firewall") or []
    if not fw:
        return "unknown", "No data"
    off = [p["name"] for p in fw if not p.get("enabled")]
    return ("fail", f"Disabled profiles: {', '.join(off)}") if off else ("pass", "All profiles enabled")


def _win_bl(i, s):
    if i.get("is_server") and not s.get("bitlocker"):
        return "unknown", "BitLocker not reported"
    bl = s.get("bitlocker") or []
    if not bl:
        return "unknown", "BitLocker not reported"
    off = [v["mount"] for v in bl if not v.get("protected") and v["mount"].upper().startswith("C")]
    return ("fail", f"OS volume unprotected: {', '.join(off)}") if off else ("pass", "OS volume protected")


def _win_def(i, s):
    d = s.get("defender") or {}
    if d.get("enabled") is None:
        return "unknown", "Defender not reporting (third-party AV?)"
    return _b(d.get("enabled") and d.get("realtime")), f"Real-time protection: {d.get('realtime')}"


def _win_sig(i, s):
    age = (s.get("defender") or {}).get("sig_age_days")
    if age is None:
        return "unknown", "No signature data"
    return ("pass" if age <= 7 else "fail"), f"Signatures {age} day(s) old"


def _win_hotfix(i, s):
    d = s.get("hotfix_newest_days")
    if d is None:
        return "unknown", "No hotfix dates"
    return ("pass" if d <= 60 else "fail"), f"Newest hotfix installed {d} days ago"


def _lin_ssh_root(i, s):
    v = (s.get("ssh") or {}).get("permitrootlogin")
    if v is None:
        return "unknown", "sshd config not readable (needs sudo)"
    return ("pass" if v in ("no", "prohibit-password", "without-password") else "fail"), f"PermitRootLogin {v}"


def _lin_ssh_pw(i, s):
    v = (s.get("ssh") or {}).get("passwordauthentication")
    if v is None:
        return "unknown", "sshd config not readable"
    return ("pass" if v == "no" else "fail"), f"PasswordAuthentication {v}"


def _lin_sel(i, s):
    se = s.get("selinux", "")
    if se:
        return ("pass" if se == "Enforcing" else "fail"), f"SELinux {se}"
    return _b(s.get("apparmor")), "AppArmor " + ("enabled" if s.get("apparmor") else "not detected")


CHECKS = {
    # ---------------- Windows
    "WIN-FW": ("windows", "Windows Firewall enabled on all profiles", "high", _win_fw,
               "Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True"),
    "WIN-BL": ("windows", "BitLocker protects the OS volume", "high", _win_bl, None),
    "WIN-DEF": ("windows", "Microsoft Defender real-time protection on", "high", _win_def,
                "Set-MpPreference -DisableRealtimeMonitoring $false"),
    "WIN-SIG": ("windows", "Antivirus signatures updated within 7 days", "medium", _win_sig,
                "Update-MpSignature"),
    "WIN-SMB1": ("windows", "SMBv1 disabled", "high",
                 lambda i, s: ("unknown", "No data") if s.get("smb1") is None else (_b(not s["smb1"]), f"SMB1 {s['smb1']}"),
                 "Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force"),
    "WIN-RDP-NLA": ("windows", "RDP requires Network Level Authentication", "high",
                    lambda i, s: ("pass", "RDP disabled") if s.get("rdp_enabled") is False else (_b(s.get("rdp_nla")), "NLA " + str(s.get("rdp_nla"))),
                    "Set-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -Value 1"),
    "WIN-UAC": ("windows", "User Account Control enabled", "medium", lambda i, s: (_b(s.get("uac")), f"EnableLUA {s.get('uac')}"),
                "Set-ItemProperty HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name EnableLUA -Value 1"),
    "WIN-GUEST": ("windows", "Guest account disabled", "medium",
                  lambda i, s: ("unknown", "No data") if s.get("guest_enabled") is None else (_b(not s["guest_enabled"]), f"Guest enabled: {s['guest_enabled']}"),
                  "Disable-LocalUser -Name Guest"),
    "WIN-AUTOLOGON": ("windows", "Automatic admin logon disabled", "high", lambda i, s: (_b(not s.get("autologon")), f"AutoAdminLogon {s.get('autologon')}"),
                      "Set-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -Name AutoAdminLogon -Value 0"),
    "WIN-SECBOOT": ("windows", "Secure Boot enabled", "low", lambda i, s: (_b(s.get("secure_boot")), f"Secure Boot {s.get('secure_boot')}"), None),
    "WIN-PATCH": ("windows", "Security patches installed within 60 days", "high", _win_hotfix, None),
    "WIN-REBOOT": ("windows", "No pending reboot", "low", lambda i, s: (_b(not s.get("reboot_pending")), f"Pending: {s.get('reboot_pending')}"), None),
    # ---------------- Linux
    "LIN-SSH-ROOT": ("linux", "SSH root login disabled", "high", _lin_ssh_root,
                     "sed -i -E 's/^#?PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && (systemctl reload sshd || systemctl reload ssh)"),
    "LIN-SSH-PW": ("linux", "SSH password authentication disabled", "medium", _lin_ssh_pw, None),
    "LIN-SSH-EMPTY": ("linux", "SSH permits no empty passwords", "high",
                      lambda i, s: ("unknown", "sshd config not readable") if "permitemptypasswords" not in (s.get("ssh") or {})
                      else (_b(s["ssh"]["permitemptypasswords"] == "no"), f"PermitEmptyPasswords {s['ssh']['permitemptypasswords']}"), None),
    "LIN-FW": ("linux", "Host firewall active", "medium", lambda i, s: (_b(s.get("firewall_active")), ""), None),
    "LIN-MAC": ("linux", "SELinux enforcing / AppArmor enabled", "medium", _lin_sel, None),
    "LIN-UID0": ("linux", "Only root has UID 0", "high",
                 lambda i, s: (_b(set(s.get("uid0") or ["root"]) <= {"root"}), ", ".join(s.get("uid0") or [])), None),
    "LIN-EMPTYPW": ("linux", "No accounts with empty passwords", "high",
                    lambda i, s: (_b(not s.get("empty_pw")), ", ".join(s.get("empty_pw") or []) or "None"), None),
    "LIN-UPDATES": ("linux", "No pending package updates", "medium",
                    lambda i, s: ("pass" if (s.get("updates_pending") or 0) == 0 else "fail", f"{s.get('updates_pending', 0)} pending"), None),
    "LIN-AUTOUPD": ("linux", "Automatic security updates enabled", "low", lambda i, s: (_b(s.get("auto_updates")), ""), None),
    "LIN-NTP": ("linux", "Time synchronised (NTP)", "low", lambda i, s: (_b(s.get("ntp_sync")), ""),
                "timedatectl set-ntp true"),
    "LIN-REBOOT": ("linux", "No pending reboot", "low", lambda i, s: (_b(not s.get("reboot_required")), ""), None),
    "LIN-UNITS": ("linux", "No failed systemd units", "low",
                  lambda i, s: (_b(not s.get("failed_units")), ", ".join(s.get("failed_units") or []) or "None"), None),
    "LIN-ENC": ("linux", "Disk encryption (LUKS) detected", "low", lambda i, s: (_b(s.get("disk_encrypted")), ""), None),
    # ---------------- macOS
    "MAC-FV": ("macos", "FileVault enabled", "high", lambda i, s: (_b(s.get("filevault")), ""), None),
    "MAC-SIP": ("macos", "System Integrity Protection enabled", "high", lambda i, s: (_b(s.get("sip")), ""), None),
    "MAC-GK": ("macos", "Gatekeeper enabled", "high", lambda i, s: (_b(s.get("gatekeeper")), ""),
               "spctl --master-enable"),
    "MAC-FW": ("macos", "Application firewall enabled", "medium", lambda i, s: (_b(s.get("firewall")), ""),
               "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate on"),
    "MAC-STEALTH": ("macos", "Firewall stealth mode enabled", "low", lambda i, s: (_b(s.get("stealth")), ""),
                    "/usr/libexec/ApplicationFirewall/socketfilterfw --setstealthmode on"),
    "MAC-AUTOCHK": ("macos", "Automatic update checks enabled", "medium", lambda i, s: (_b(s.get("auto_check")), ""),
                    "defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled -bool true"),
    "MAC-AUTOINST": ("macos", "Automatic macOS updates install", "low", lambda i, s: (_b(s.get("auto_install")), ""),
                     "defaults write /Library/Preferences/com.apple.SoftwareUpdate AutomaticallyInstallMacOSUpdates -bool true"),
    "MAC-GUEST": ("macos", "Guest login disabled", "medium", lambda i, s: (_b(not s.get("guest")), ""),
                  "defaults write /Library/Preferences/com.apple.loginwindow GuestEnabled -bool false"),
    "MAC-SSH": ("macos", "Remote Login (SSH) off unless managed", "low", lambda i, s: (_b(not s.get("remote_login")), "Remote Login on (ITCenteral itself needs it)" if s.get("remote_login") else ""), None),
    "MAC-MDM": ("macos", "Enrolled in an MDM", "low", lambda i, s: (_b(s.get("mdm_enrolled")), ""), None),
}


def catalog(os_family: str | None = None) -> list[dict]:
    return [{"id": k, "os_family": v[0], "title": v[1], "severity": v[2], "remediable": v[4] is not None}
            for k, v in CHECKS.items() if not os_family or v[0] == os_family]


def evaluate(device: dict, only: list[str] | None = None) -> list[dict]:
    info, sec = json.loads(device.get("info") or "{}"), json.loads(device.get("security") or "{}")
    out = []
    for cid, (fam, title, sev, fn, _) in CHECKS.items():
        if fam != device["os_family"] or (only and cid not in only):
            continue
        try:
            res, detail = fn(info, sec)
        except Exception as e:  # malformed data from host must never crash the scan
            logger.warning("check %s could not be evaluated: %r", cid, e)
            res, detail = "unknown", "Could not evaluate this check from the collected data"
        out.append({"check_id": cid, "title": title, "severity": sev, "result": res, "detail": detail})
    return out


def store(device_id: int, results: list[dict]) -> None:
    now = time.time()
    for r in results:
        db.run("""INSERT INTO compliance(device_id,check_id,title,severity,result,detail,checked) VALUES(?,?,?,?,?,?,?)
                  ON CONFLICT(device_id,check_id) DO UPDATE SET title=excluded.title, severity=excluded.severity,
                  result=excluded.result, detail=excluded.detail, checked=excluded.checked""",
               (device_id, r["check_id"], r["title"], r["severity"], r["result"], r["detail"], now))


def score(results: list[dict]) -> int | None:
    w = {"high": 3, "medium": 2, "low": 1}
    scored = [r for r in results if r["result"] in ("pass", "fail")]
    if not scored:
        return None
    total = sum(w[r["severity"]] for r in scored)
    return round(100 * sum(w[r["severity"]] for r in scored if r["result"] == "pass") / total)


def remediation_command(check_id: str) -> str | None:
    c = CHECKS.get(check_id)
    return c[4] if c else None


from . import mobile  # noqa: E402  (registers the Android/iOS checks)
CHECKS.update(mobile.CHECKS)
