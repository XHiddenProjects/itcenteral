import io
import json
import zipfile

import pytest

from app import actions, collectors, compliance, deploy, network, updater, vulns

LINUX_OUT = """###os
PRETTY_NAME="Ubuntu 22.04.4 LTS"
ID=ubuntu
VERSION_ID="22.04"
###kernel
5.15.0-100-generic
###host
web01.corp.local
###cpu
CPU(s):                          4
Model name:                      Intel(R) Xeon(R)
###mem
MemTotal:        8123456 kB
###uptime
123456.78 1111.00
###hw
Dell Inc.
PowerEdge R440
ABC123
###disks
/dev/sda2 ext4 102400000 40960000 61440000 41% /
###nics
eth0 inet 10.0.0.10/24
lo inet 127.0.0.1/8
###pkgs
openssl\t3.0.2-0ubuntu1.15\topenssl\t3.0.2-0ubuntu1.15
libssl3\t3.0.2-0ubuntu1.15\topenssl\t3.0.2-0ubuntu1.15
###ssh
permitrootlogin yes
passwordauthentication yes
###fw
Status: active
###mac
apparmor
###uid0
root
toor
###emptypw

###updates
12
###reboot
yes
###failed
foo.service
###autoupd
enabled
###ntp
yes
###crypt
0
###sudoers
alice,bob
""".replace("\\t", "\t")

MAC_OUT = """###sw
ProductName:		macOS
ProductVersion:		14.5
BuildVersion:		23F79
###host
Alice's MacBook
alice-mbp.local
###hw
Hardware Overview:
      Model Name: MacBook Pro
      Chip: Apple M3
      Total Number of Cores: 8 (4 performance and 4 efficiency)
      Memory: 16 GB
      Serial Number (system): C02XYZ
###boot
{ sec = 1700000000, usec = 0 } Tue Nov 14 2023
###apps
Safari\t17.5
Slack\t4.38
###fv
FileVault is On.
###sip
System Integrity Protection status: enabled.
###gk
assessments enabled
###fw
Firewall is disabled. (State = 0)
Stealth mode disabled
###autoupd
AutomaticCheckEnabled=1
AutomaticallyInstallMacOSUpdates=0
CriticalUpdateInstall=1
###remote
Remote Login: Off
###mdm
Enrolled via DEP: No
MDM enrollment: No
###admins
GroupMembership: root alice
###guest
0
""".replace("\\t", "\t")


def _dev(os_family, parsed):
    return {"os_family": os_family, "info": json.dumps(parsed["info"]), "security": json.dumps(parsed["security"])}


def test_linux_parser_and_compliance():
    p = collectors.parse_linux(LINUX_OUT)
    assert p["info"]["os_id"] == "ubuntu" and p["info"]["ram_mb"] == 7933
    assert {s["name"] for s in p["software"]} == {"openssl", "libssl3"}
    assert p["software"][1]["source_name"] == "openssl"
    res = {r["check_id"]: r["result"] for r in compliance.evaluate(_dev("linux", p))}
    assert res["LIN-SSH-ROOT"] == "fail"
    assert res["LIN-UID0"] == "fail"
    assert res["LIN-FW"] == "pass" and res["LIN-NTP"] == "pass"
    assert res["LIN-UPDATES"] == "fail" and res["LIN-REBOOT"] == "fail"
    assert 0 < compliance.score(compliance.evaluate(_dev("linux", p))) < 100


def test_macos_parser_and_compliance():
    p = collectors.parse_macos(MAC_OUT)
    assert p["info"]["os_name"] == "macOS 14.5" and p["info"]["ram_mb"] == 16384 and p["info"]["serial"] == "C02XYZ"
    sec = p["security"]
    assert sec["filevault"] and sec["sip"] and sec["gatekeeper"] and not sec["firewall"] and not sec["mdm_enrolled"]
    assert sec["auto_check"] and not sec["auto_install"] and not sec["remote_login"]
    res = {r["check_id"]: r["result"] for r in compliance.evaluate(_dev("macos", p))}
    assert res["MAC-FV"] == "pass" and res["MAC-FW"] == "fail" and res["MAC-MDM"] == "fail"
    assert {s["name"] for s in p["software"]} == {"Safari", "Slack"}


def test_windows_parser_and_compliance():
    sample = {"info": {"hostname": "WIN01", "os_name": "Microsoft Windows Server 2016 Standard", "os_version": "10.0.14393", "domain_role": 3,
                       "disks": {"drive": "C:", "size_gb": 100, "free_gb": 20}, "nics": [], "hotfixes": [{"id": "KB1", "installed": "2020-01-02"}],
                       "services": [], "features": []},
              "security": {"firewall": [{"name": "Public", "enabled": False}], "defender": {"enabled": True, "realtime": True, "sig_age_days": 2},
                           "bitlocker": [{"mount": "C:", "protected": False}], "smb1": True, "rdp_enabled": True, "rdp_nla": False, "uac": True,
                           "guest_enabled": False, "local_admins": "Administrator", "autologon": False, "secure_boot": True, "reboot_pending": False},
              "software": {"name": "7-Zip", "version": "23.01", "publisher": "Igor Pavlov"}}
    p = collectors.parse_windows("noise" + json.dumps(sample))
    assert p["info"]["is_server"] and isinstance(p["info"]["disks"], list) and isinstance(p["security"]["local_admins"], list)
    assert p["software"][0]["name"] == "7-Zip"
    res = {r["check_id"]: r["result"] for r in compliance.evaluate(_dev("windows", p))}
    assert res["WIN-FW"] == "fail" and res["WIN-SMB1"] == "fail" and res["WIN-RDP-NLA"] == "fail" and res["WIN-BL"] == "fail"
    assert res["WIN-DEF"] == "pass" and res["WIN-UAC"] == "pass"
    assert res["WIN-PATCH"] == "fail"  # newest hotfix from 2020


def test_osv_ecosystem_and_eol():
    assert vulns.osv_ecosystem({"os_id": "ubuntu", "os_version": "22.04"}) == "Ubuntu:22.04"
    assert vulns.osv_ecosystem({"os_id": "debian", "os_version": "12.5"}) == "Debian:12"
    assert vulns.osv_ecosystem({"os_id": "fedora", "os_version": "40"}) is None
    old = {"os_family": "linux", "info": json.dumps({"os_id": "ubuntu", "os_version": "18.04", "os_name": "Ubuntu 18.04"})}
    assert vulns.eol_findings(old)[0]["severity"] == "high"
    win = {"os_family": "windows", "info": json.dumps({"os_name": "Microsoft Windows Server 2012 R2 Standard"})}
    assert vulns.eol_findings(win)
    new = {"os_family": "linux", "info": json.dumps({"os_id": "ubuntu", "os_version": "24.04", "os_name": "Ubuntu 24.04"})}
    assert vulns.eol_findings(new) == []


def test_cvss_calculation():
    # Known vectors: 9.8 (network, no privs, high CIA), 5.3 (confidentiality-low only)
    assert vulns._approx_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert vulns._approx_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N") == 5.3
    assert vulns._approx_cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0


def test_snmp_roundtrip():
    pkt = network.snmp_build_get("public", list(network.SNMP_OIDS.values()), 42)
    assert pkt[0] == 0x30 and b"public" in pkt
    # hand-built GetResponse: sysName.0 = "router1"
    oid = network._oid("1.3.6.1.2.1.1.5.0")
    vb = network._tlv(0x30, oid + network._tlv(4, b"router1"))
    pdu = network._tlv(0xA2, network._int(42) + network._int(0) + network._int(0) + network._tlv(0x30, vb))
    resp = network._tlv(0x30, network._int(1) + network._tlv(4, b"public") + pdu)
    assert network.snmp_parse(resp) == {"1.3.6.1.2.1.1.5.0": "router1"}


def test_scope_parsing():
    assert len(network.parse_scope("192.168.1.0/24")) == 254
    with pytest.raises(ValueError):
        network.parse_scope("1.1.1.0/24")
    with pytest.raises(ValueError):
        network.parse_scope("10.0.0.0/8")
    with pytest.raises(ValueError):
        network.parse_scope("not-a-cidr")


def test_action_parameters_are_validated_and_quoted():
    cmd, _ = actions.build("service_restart", "linux", {"name": "nginx"})
    assert "systemctl restart nginx" in cmd
    for bad in ["nginx; rm -rf /", "a$(id)", "x`id`", "a|b", "x" * 200]:
        with pytest.raises(ValueError):
            actions.build("service_restart", "linux", {"name": bad})
        with pytest.raises(ValueError):
            actions.build("service_restart", "windows", {"name": bad})
    cmd, _ = actions.build("service_restart", "windows", {"name": "Spooler"})
    assert "'Spooler'" in cmd
    with pytest.raises(ValueError):
        actions.build("nonexistent", "linux", {})
    # numeric params are clamped
    assert "shutdown -r +60" in actions.build("reboot", "linux", {"delay": "9999"})[0]


def test_deploy_commands():
    msi = {"type": "msi", "url": "https://dl.example.com/a.msi", "sha256": "ab" * 32}
    cmd = deploy.build_command("windows", msi, "install")
    assert "Get-FileHash" in cmd and ("AB" * 32) in cmd and "msiexec" in cmd
    lin = deploy.build_command("linux", {"type": "pkg", "name": "htop"}, "uninstall")
    assert "apt-get remove -y htop" in lin and "dnf remove -y htop" in lin
    pkg = deploy.build_command("macos", {"type": "pkg_url", "url": "https://x.example/a.pkg", "sha256": "cd" * 32}, "install")
    assert "shasum -a 256 -c" in pkg and "installer -pkg" in pkg
    with pytest.raises(ValueError):
        deploy.build_command("macos", {"type": "pkg_url", "url": "https://x.example/a.pkg", "sha256": "cd" * 32}, "uninstall")


def test_update_zip_slip_blocked(tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../../evil.txt", "x")
    buf.seek(0)
    with zipfile.ZipFile(buf) as z, pytest.raises(updater.UpdateError):
        updater._safe_extract(z, tmp_path / "out")
    assert not (tmp_path.parent / "evil.txt").exists()


def test_update_version_comparison(monkeypatch):
    from packaging.version import Version
    assert Version("1.10.0") > Version("1.9.9") and Version("1.0.1") > Version("1.0.0")

    class R:
        status_code = 200

        def raise_for_status(self): pass

        def json(self):
            return {"tag_name": "v9.0.0", "body": "notes", "html_url": "https://github.com/o/r/releases/v9",
                    "assets": [{"name": "ITCenteral-9.0.0-win-x64.exe", "size": 1, "browser_download_url": "https://x/e.exe", "url": "https://api/x"}]}
    monkeypatch.setattr(updater.requests, "get", lambda *a, **k: R())
    from app import db
    db.set_setting("update_repo", "acme/itcenteral")
    info = updater.check()
    assert info["available"] and info["latest"] == "9.0.0" and info["configured"]
    r = updater.check.__globals__["db"].get_setting("update_status")
    assert r["available"] is True


def test_osv_matching_with_kev_enrichment(monkeypatch):
    """OSV + KEV logic against canned API responses (the live API is not called in tests)."""
    from app import db
    db.init()
    did = db.insert("devices", name="ubu", address="10.1.1.1", os_family="linux", protocol="ssh", created=1.0,
                    info=json.dumps({"os_id": "ubuntu", "os_version": "22.04", "os_name": "Ubuntu 22.04"}), last_scan=1.0)
    db.insert("software", device_id=did, name="libssl3", version="3.0.2-1", publisher="", source_name="openssl", source_version="3.0.2-1")

    class Resp:
        status_code = 200
        def raise_for_status(self): pass
        def json(self): return {"results": [{"vulns": [{"id": "USN-1234-1"}]}]}
    seen = {}
    def fake_post(url, json=None, timeout=None):
        seen["q"] = json["queries"][0]
        return Resp()
    monkeypatch.setattr(vulns.requests, "post", fake_post)
    monkeypatch.setattr(vulns, "load_kev", lambda: {"CVE-2024-0001"})
    monkeypatch.setattr(vulns, "_vuln_detail", lambda vid: {
        "id": vid, "summary": "openssl overflow", "aliases": ["CVE-2024-0001"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"name": "openssl"}, "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.2-2"}]}]}]})
    dev = db.one("SELECT * FROM devices WHERE id=?", (did,))
    findings, note = vulns.scan_packages(dev)
    assert seen["q"] == {"package": {"name": "openssl", "ecosystem": "Ubuntu:22.04"}, "version": "3.0.2-1"}  # source package is queried
    assert len(findings) == 1
    f = findings[0]
    assert (f["ref"], f["severity"], f["cvss"], f["kev"], f["fixed"]) == ("CVE-2024-0001", "critical", 9.8, 1, "3.0.2-2")
    stats = vulns.store_findings(did, findings)
    assert stats["new"] == 1
    assert vulns.store_findings(did, [])["total"] == 0           # fixed upstream -> auto-resolved
    assert db.one("SELECT status FROM findings WHERE device_id=?", (did,))["status"] == "resolved"


def test_linux_parser_cpu_fallback_without_lscpu():
    out = LINUX_OUT.replace("CPU(s):                          4\nModel name:                      Intel(R) Xeon(R)",
                            "CPU(s): 8\nModel name: AMD EPYC 7B13")
    p = collectors.parse_linux(out)
    assert p["info"]["cores"] == 8 and p["info"]["cpu"] == "AMD EPYC 7B13"
    assert "command -v lscpu" in collectors.LINUX_SCRIPT and "nproc" in collectors.LINUX_SCRIPT


def test_linux_firewall_counts_tolerate_padded_wc_output():
    """BSD/macOS `wc -l` pads numbers with spaces ('nft:       0'); parsing must not crash."""
    from app import collectors
    out = "###host\nh\n###fw\nnft:       0\nipt:       0\n"
    assert collectors.parse_linux(out)["security"]["firewall_active"] is False
    out = "###host\nh\n###fw\nnft:      12\nipt:       0\n"
    assert collectors.parse_linux(out)["security"]["firewall_active"] is True
