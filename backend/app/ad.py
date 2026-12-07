"""Active Directory management + security hygiene audit over LDAP/LDAPS (ldap3)."""
import datetime as dt
import re
import logging
import ssl
import time

import ldap3
from ldap3.utils.conv import escape_filter_chars

from . import db, security
from .errors import PublicError, UserError

USER_ATTRS = ["sAMAccountName", "displayName", "mail", "userAccountControl", "lastLogonTimestamp", "pwdLastSet",
              "lockoutTime", "memberOf", "whenCreated", "distinguishedName", "department", "title", "description",
              "servicePrincipalName", "adminCount"]
COMP_ATTRS = ["name", "dNSHostName", "operatingSystem", "operatingSystemVersion", "lastLogonTimestamp",
              "userAccountControl", "distinguishedName", "whenCreated"]
UAC = {"DISABLED": 0x2, "LOCKOUT": 0x10, "PASSWD_NOTREQD": 0x20, "DONT_EXPIRE": 0x10000, "TRUSTED_FOR_DELEGATION": 0x80000,
       "DONT_REQ_PREAUTH": 0x400000, "SERVER_TRUST": 0x2000}
PRIV_GROUPS = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators", "Account Operators",
               "Backup Operators", "Server Operators"]


logger = logging.getLogger("itcenteral.ad")


class ADError(PublicError):
    pass


class ADInputError(ADError, UserError):
    """A request that is wrong or refused by our own safety rules (reported as 400), not a directory failure."""


def get_config() -> dict | None:
    return db.get_setting("ad_config")


def public_config() -> dict:
    c = dict(get_config() or {})
    c.pop("bind_password", None)
    c["has_password"] = bool((get_config() or {}).get("bind_password"))
    return c


def save_config(cfg: dict) -> None:
    old = get_config() or {}
    pw = cfg.get("bind_password")
    sealed = security.seal({"p": pw}).decode() if pw else old.get("bind_password", "")
    db.set_setting("ad_config", {
        "server": cfg["server"].strip(), "port": int(cfg.get("port") or (636 if cfg.get("use_ssl", True) else 389)),
        "use_ssl": bool(cfg.get("use_ssl", True)), "verify_tls": bool(cfg.get("verify_tls", True)),
        "base_dn": cfg["base_dn"].strip(), "bind_user": cfg["bind_user"].strip(), "bind_password": sealed})


def connect() -> ldap3.Connection:
    cfg = get_config()
    if not cfg:
        raise ADError("Active Directory is not configured (Settings -> Active Directory)")
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED if cfg.get("verify_tls", True) else ssl.CERT_NONE,
                    version=ssl.PROTOCOL_TLS_CLIENT) if cfg["use_ssl"] else None
    server = ldap3.Server(cfg["server"], port=cfg["port"], use_ssl=cfg["use_ssl"], tls=tls,
                          get_info=ldap3.NONE, connect_timeout=8)
    pw = security.unseal(cfg["bind_password"].encode())["p"]
    try:
        c = ldap3.Connection(server, user=cfg["bind_user"], password=pw, authentication=ldap3.SIMPLE,
                             auto_bind=True, receive_timeout=30, raise_exceptions=False)
    except ldap3.core.exceptions.LDAPException as e:
        logger.warning("LDAP connection to %s failed: %r", cfg["server"], e)
        raise ADError("LDAP connection failed (check the server name, port, TLS setting and bind credentials)")
    return c


# --------------------------------------------------------------------------- value helpers
def _i(v, default=0) -> int:
    if isinstance(v, list):
        v = v[0] if v else default
    try:
        return int(v)
    except (TypeError, ValueError):
        return default


def _ts(v):
    """AD FILETIME / datetime / generalized-time -> epoch seconds or None."""
    if isinstance(v, list):
        v = v[0] if v else None
    if v in (None, "", 0, "0", "9223372036854775807", 9223372036854775807):
        return None
    if isinstance(v, dt.datetime):
        return v.timestamp() if v.tzinfo else v.replace(tzinfo=dt.timezone.utc).timestamp()
    try:
        n = int(v)
        return None if n <= 0 else n / 1e7 - 11644473600
    except (TypeError, ValueError):
        pass
    try:
        return dt.datetime.strptime(str(v)[:14], "%Y%m%d%H%M%S").replace(tzinfo=dt.timezone.utc).timestamp()
    except ValueError:
        return None


def _s(v) -> str:
    if isinstance(v, list):
        v = v[0] if v else ""
    return "" if v is None else str(v)


def _search(c, flt, attrs, limit=500, base=None):
    cfg = get_config()
    out = []
    gen = c.extend.standard.paged_search(base or cfg["base_dn"], flt, attributes=attrs, paged_size=500, generator=True)
    for e in gen:
        if e.get("type") == "searchResEntry":
            out.append(e)
            if len(out) >= limit:
                break
    return out


def _user_row(e) -> dict:
    a = e["attributes"]
    uac = _i(a.get("userAccountControl"))
    return {"sam": _s(a.get("sAMAccountName")), "name": _s(a.get("displayName")), "mail": _s(a.get("mail")),
            "dn": e["dn"], "enabled": not uac & UAC["DISABLED"], "locked": _ts(a.get("lockoutTime")) is not None,
            "pwd_never_expires": bool(uac & UAC["DONT_EXPIRE"]), "last_logon": _ts(a.get("lastLogonTimestamp")),
            "pwd_last_set": _ts(a.get("pwdLastSet")), "department": _s(a.get("department")), "title": _s(a.get("title")),
            "groups": [g.split(",")[0][3:] for g in (a.get("memberOf") or [])][:50], "created": _ts(a.get("whenCreated"))}


# --------------------------------------------------------------------------- queries
def test() -> dict:
    c = connect()
    try:
        r = c.search(get_config()["base_dn"], "(objectClass=domain)", search_scope=ldap3.BASE, attributes=["name"])
        return {"ok": True, "tls": bool(c.tls_started or get_config()["use_ssl"]), "domain": _s(c.entries[0].name) if c.entries else ""}
    finally:
        c.unbind()


def search_users(q: str = "", limit: int = 200) -> list[dict]:
    c = connect()
    try:
        base = "(&(objectCategory=person)(objectClass=user)"
        if q:
            term = escape_filter_chars(q)
            base += f"(|(sAMAccountName=*{term}*)(displayName=*{term}*)(mail=*{term}*))"
        return [_user_row(e) for e in _search(c, base + ")", USER_ATTRS, limit)]
    finally:
        c.unbind()


def _find_user(c, sam: str) -> dict:
    res = _search(c, f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter_chars(sam)}))", USER_ATTRS, 1)
    if not res:
        raise ADError(f"User {sam} not found")
    return res[0]


def user_action(sam: str, action: str, value: str | None = None, must_change: bool = True) -> str:
    c = connect()
    try:
        e = _find_user(c, sam)
        dn, uac = e["dn"], _i(e["attributes"].get("userAccountControl"))
        if action == "unlock":
            ok = c.modify(dn, {"lockoutTime": [(ldap3.MODIFY_REPLACE, [0])]})
        elif action in ("enable", "disable"):
            new = (uac & ~UAC["DISABLED"]) if action == "enable" else (uac | UAC["DISABLED"])
            ok = c.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [new])]})
        elif action == "reset_password":
            if not (get_config()["use_ssl"] or c.tls_started):
                raise ADError("Password changes require LDAPS (enable SSL in AD settings)")
            if not value or len(value) < 12:
                raise ADError("Password must be at least 12 characters")
            ok = c.extend.microsoft.modify_password(dn, value)
            if ok and must_change:
                c.modify(dn, {"pwdLastSet": [(ldap3.MODIFY_REPLACE, [0])]})
        else:
            raise ADError("Unknown action")
        if not ok:
            raise ADError(f"Directory refused the change: {c.result.get('description')} {c.result.get('message', '')}".strip())
        return f"{action} succeeded for {sam}"
    finally:
        c.unbind()


def search_groups(q: str = "", limit: int = 200) -> list[dict]:
    c = connect()
    try:
        flt = "(objectClass=group)" if not q else f"(&(objectClass=group)(cn=*{escape_filter_chars(q)}*))"
        return [{"name": _s(e["attributes"].get("cn")), "dn": e["dn"], "description": _s(e["attributes"].get("description")),
                 "members": len(e["attributes"].get("member") or [])}
                for e in _search(c, flt, ["cn", "description", "member"], limit)]
    finally:
        c.unbind()


def group_members(group_dn: str, limit: int = 500) -> list[dict]:
    c = connect()
    try:
        flt = f"(&(objectCategory=person)(objectClass=user)(memberOf:1.2.840.113556.1.4.1941:={escape_filter_chars(group_dn)}))"
        return [_user_row(e) for e in _search(c, flt, USER_ATTRS, limit)]
    finally:
        c.unbind()


def group_membership(sam: str, group_dn: str, add: bool) -> str:
    c = connect()
    try:
        e = _find_user(c, sam)
        fn = c.extend.microsoft.add_members_to_groups if add else c.extend.microsoft.remove_members_from_groups
        if not fn([e["dn"]], group_dn):
            raise ADError(f"Directory refused: {c.result.get('description')}")
        return f"{'Added' if add else 'Removed'} {sam}"
    finally:
        c.unbind()


# --------------------------------------------------------------------------- create / update / delete (users and groups)
_SAM = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$")
_GNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_TEXT = re.compile(r"^[^\x00-\x1f]{0,256}$")
GROUP_TYPES = {("global", True): -2147483646, ("universal", True): -2147483640, ("domainlocal", True): -2147483644,
               ("global", False): 2, ("universal", False): 8, ("domainlocal", False): 4}
USER_EDIT = {"name": "displayName", "first": "givenName", "last": "sn", "mail": "mail", "department": "department",
             "title": "title", "phone": "telephoneNumber", "description": "description"}
PROTECTED_USERS = {"administrator", "krbtgt", "guest"}


def _base() -> str:
    return get_config()["base_dn"]


def _in_base(dn: str) -> bool:
    b = _base().lower().replace(" ", "")
    d = (dn or "").lower().replace(" ", "")
    return d == b or d.endswith("," + b)


def _container(ou: str | None) -> str:
    """Where new objects go: the given OU/container (must be inside the configured base) or CN=Users."""
    if not ou:
        return "CN=Users," + _base()
    if not _in_base(ou) or not re.match(r"^(OU|CN)=", ou, re.I) or len(ou) > 500:
        raise ADInputError("The container must be an OU or CN inside the configured base DN")
    return ou


def _domain_suffix() -> str:
    parts = [p.split("=", 1)[1] for p in _base().split(",") if p.strip().lower().startswith("dc=")]
    return ".".join(parts)


def _check_text(label: str, v) -> str:
    v = "" if v is None else str(v).strip()
    if not _TEXT.match(v):
        raise ADInputError(f"{label} contains characters that are not allowed or is too long")
    return v


def _refused(c) -> ADError:
    return ADError(f"Directory refused the change: {c.result.get('description')} {c.result.get('message', '')}".strip())


def _guard_user(sam: str, row_attrs: dict) -> None:
    cfg = get_config()
    bind = str(cfg.get("bind_user") or "")
    me = ""
    if bind and "=" not in bind:  # DOMAIN\\user or user@domain; a DN cannot be compared by name
        me = bind.split("\\")[-1].split("@")[0]
    if sam.lower() in PROTECTED_USERS or (me and sam.lower() == me.lower()):
        raise ADInputError(f"{sam} is a protected account (built-in or the account ITCenteral uses) and cannot be changed this way")
    if _i(row_attrs.get("adminCount")) == 1:
        raise ADInputError(f"{sam} is a privileged account (adminCount=1). Change privileged accounts in Active Directory itself")


def create_user(sam: str, password: str, first: str = "", last: str = "", name: str = "", mail: str = "", ou: str | None = None,
                department: str = "", title: str = "", enabled: bool = True, must_change: bool = True) -> str:
    if not _SAM.match(sam or ""):
        raise ADInputError("Account name must be 1-20 letters, digits, dot, dash or underscore")
    if not password or len(password) < 12:
        raise ADInputError("Password must be at least 12 characters")
    first, last, mail = _check_text("First name", first), _check_text("Last name", last), _check_text("Email", mail)
    department, title = _check_text("Department", department), _check_text("Title", title)
    display = _check_text("Display name", name) or (f"{first} {last}".strip() or sam)
    cn = re.sub(r'[\\,+"<>;=#/]', " ", display).strip()[:64] or sam
    container = _container(ou)
    c = connect()
    try:
        if not (get_config()["use_ssl"] or c.tls_started):
            raise ADInputError("Creating accounts needs LDAPS (enable SSL in AD settings) because the password is set over LDAP")
        if _search(c, f"(sAMAccountName={escape_filter_chars(sam)})", ["sAMAccountName"], 1):
            raise ADInputError(f"An account named {sam} already exists")
        dn = f"CN={ldap3.utils.dn.escape_rdn(cn)},{container}"
        attrs = {"sAMAccountName": sam, "userPrincipalName": f"{sam}@{_domain_suffix()}", "displayName": display, "userAccountControl": 514}
        for k, v in (("givenName", first), ("sn", last), ("mail", mail), ("department", department), ("title", title)):
            if v:
                attrs[k] = v
        if not c.add(dn, ["top", "person", "organizationalPerson", "user"], attrs):
            raise _refused(c)
        try:
            if not c.extend.microsoft.modify_password(dn, password):
                raise _refused(c)
            flags = 512 if enabled else 514
            if not c.modify(dn, {"userAccountControl": [(ldap3.MODIFY_REPLACE, [flags])]}):
                raise _refused(c)
            if must_change and not c.modify(dn, {"pwdLastSet": [(ldap3.MODIFY_REPLACE, [0])]}):
                raise _refused(c)
        except Exception:
            c.delete(dn)  # do not leave a half-made, password-less account behind
            raise
        return f"Created {sam}" + ("" if enabled else " (disabled)")
    finally:
        c.unbind()


def update_user(sam: str, changes: dict) -> str:
    mods = {}
    for k, v in changes.items():
        if k not in USER_EDIT:
            raise ADInputError(f"Cannot change “{k}”")
        v = _check_text(k, v)
        mods[USER_EDIT[k]] = [(ldap3.MODIFY_REPLACE, [v] if v else [])]
    if not mods:
        raise ADInputError("Nothing to change")
    c = connect()
    try:
        e = _find_user_full(c, sam)
        _guard_user(sam, e["attributes"])
        if not c.modify(e["dn"], mods):
            raise _refused(c)
        return f"Updated {sam}"
    finally:
        c.unbind()


def _find_user_full(c, sam: str) -> dict:
    res = _search(c, f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={escape_filter_chars(sam)}))", USER_ATTRS + ["adminCount"], 1)
    if not res:
        raise ADInputError(f"User {sam} not found")
    return res[0]


def delete_user(sam: str) -> str:
    c = connect()
    try:
        e = _find_user_full(c, sam)
        _guard_user(sam, e["attributes"])
        if not c.delete(e["dn"]):
            raise _refused(c)
        return f"Deleted {sam}"
    finally:
        c.unbind()


def _find_group(c, dn: str) -> dict:
    if not _in_base(dn):
        raise ADInputError("That group is outside the configured base DN")
    res = _search(c, "(objectClass=group)", ["cn", "adminCount", "objectSid", "groupType"], 1, base=dn)
    if not res:
        raise ADInputError("Group not found")
    return res[0]


def _guard_group(e: dict) -> None:
    a = e["attributes"]
    name = _s(a.get("cn"))
    sid = a.get("objectSid")
    sid = sid[0] if isinstance(sid, list) and sid else sid
    rid = None
    if isinstance(sid, str) and sid.startswith("S-"):
        try:
            rid = int(sid.rsplit("-", 1)[1])
        except ValueError:
            rid = None
    if name in PRIV_GROUPS or _i(a.get("adminCount")) == 1 or (rid is not None and rid < 1000):
        raise ADInputError(f"“{name}” is a built-in or privileged group and cannot be changed or deleted here")


def create_group(name: str, description: str = "", scope: str = "global", security: bool = True, ou: str | None = None) -> str:
    if not _GNAME.match(name or ""):
        raise ADInputError("Group name must be 1-64 letters, digits, spaces, dot, dash or underscore")
    if (scope, bool(security)) not in GROUP_TYPES:
        raise ADInputError("Scope must be global, universal or domainlocal")
    if name in PRIV_GROUPS:
        raise ADInputError("That name belongs to a built-in privileged group")
    description = _check_text("Description", description)
    container = _container(ou)
    c = connect()
    try:
        if _search(c, f"(sAMAccountName={escape_filter_chars(name)})", ["sAMAccountName"], 1):
            raise ADInputError(f"An object named {name} already exists")
        attrs = {"sAMAccountName": name, "groupType": GROUP_TYPES[(scope, bool(security))]}
        if description:
            attrs["description"] = description
        if not c.add(f"CN={ldap3.utils.dn.escape_rdn(name)},{container}", ["top", "group"], attrs):
            raise _refused(c)
        return f"Created group {name}"
    finally:
        c.unbind()


def update_group(dn: str, description: str) -> str:
    description = _check_text("Description", description)
    c = connect()
    try:
        _guard_group(_find_group(c, dn))
        if not c.modify(dn, {"description": [(ldap3.MODIFY_REPLACE, [description] if description else [])]}):
            raise _refused(c)
        return "Updated group"
    finally:
        c.unbind()


def delete_group(dn: str) -> str:
    c = connect()
    try:
        e = _find_group(c, dn)
        _guard_group(e)
        if not c.delete(dn):
            raise _refused(c)
        return f"Deleted group {_s(e['attributes'].get('cn'))}"
    finally:
        c.unbind()


def search_computers(q: str = "", limit: int = 300) -> list[dict]:
    c = connect()
    try:
        flt = "(objectCategory=computer)" if not q else f"(&(objectCategory=computer)(name=*{escape_filter_chars(q)}*))"
        rows = []
        for e in _search(c, flt, COMP_ATTRS, limit):
            a = e["attributes"]
            rows.append({"name": _s(a.get("name")), "dns": _s(a.get("dNSHostName")), "os": _s(a.get("operatingSystem")),
                         "os_version": _s(a.get("operatingSystemVersion")), "last_logon": _ts(a.get("lastLogonTimestamp")),
                         "enabled": not _i(a.get("userAccountControl")) & UAC["DISABLED"], "dn": e["dn"]})
        return rows
    finally:
        c.unbind()


# --------------------------------------------------------------------------- security audit
def audit(stale_days: int = 90) -> dict:
    c = connect()
    try:
        cutoff = time.time() - stale_days * 86400
        users = [_user_row(e) for e in _search(c, "(&(objectCategory=person)(objectClass=user))", USER_ATTRS, 20000)]
        comps = search_computers("", 20000)

        def bits(flt):
            return [_s(e["attributes"].get("sAMAccountName") or e["attributes"].get("name"))
                    for e in _search(c, flt, ["sAMAccountName", "name"], 2000)]

        def ldap_bit(mask):
            return f"(userAccountControl:1.2.840.113556.1.4.803:={mask})"
        base_u = "(&(objectCategory=person)(objectClass=user)(!(userAccountControl:1.2.840.113556.1.4.803:=2))"
        priv = {}
        for g in PRIV_GROUPS:
            gs = _search(c, f"(&(objectClass=group)(cn={escape_filter_chars(g)}))", ["cn"], 1)
            if gs:
                priv[g] = [u["sam"] for u in group_members(gs[0]["dn"], 1000)]
        findings = {
            "stale_users": [u["sam"] for u in users if u["enabled"] and (u["last_logon"] or 0) < cutoff],
            "stale_computers": [x["name"] for x in comps if x["enabled"] and (x["last_logon"] or 0) < cutoff],
            "password_never_expires": [u["sam"] for u in users if u["enabled"] and u["pwd_never_expires"]],
            "password_not_required": bits(base_u + ldap_bit(UAC["PASSWD_NOTREQD"]) + ")"),
            "no_kerberos_preauth": bits(base_u + ldap_bit(UAC["DONT_REQ_PREAUTH"]) + ")"),
            "kerberoastable_users": bits(base_u + "(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))"),
            "unconstrained_delegation": bits("(&(objectCategory=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288)"
                                             "(!(userAccountControl:1.2.840.113556.1.4.803:=8192)))"),
            "locked_out": [u["sam"] for u in users if u["locked"]],
            "legacy_os_computers": [x["name"] for x in comps if any(k in x["os"] for k in ("2003", "2008", "XP", "Vista", "Windows 7", "2012"))],
        }
        return {"summary": {"users": len(users), "enabled_users": sum(u["enabled"] for u in users), "computers": len(comps)},
                "privileged_groups": priv, "findings": findings, "stale_days": stale_days}
    finally:
        c.unbind()


# --------------------------------------------------------------------------- auto-detection
_IGNORED_DOMAINS = {"workgroup", "local", "lan", "home", "localdomain", "internal", "localhost"}


def _domain_candidates() -> list[dict]:
    """Where an AD domain name can be learned without asking the admin."""
    import json
    import os
    import re
    import socket
    found: dict[str, dict] = {}

    def add(domain: str | None, source: str, evidence: int = 1) -> None:
        d = (domain or "").strip().strip(".").lower()
        if "." not in d or d.split(".")[-1] in _IGNORED_DOMAINS or d in _IGNORED_DOMAINS:
            return
        e = found.setdefault(d, {"domain": d, "sources": [], "joined_devices": 0})
        if source not in e["sources"]:
            e["sources"].append(source)
        if source == "joined devices":
            e["joined_devices"] += evidence

    for r in db.q("SELECT info FROM devices WHERE os_family='windows'"):
        try:
            i = json.loads(r["info"] or "{}")
        except ValueError:
            continue
        if i.get("domain_joined"):
            add(i.get("domain"), "joined devices")
    add(os.getenv("USERDNSDOMAIN"), "this computer's domain")
    try:
        add(socket.getfqdn().split(".", 1)[1] if "." in socket.getfqdn() else "", "this computer's DNS name")
    except (OSError, IndexError):
        pass
    try:
        for ln in open("/etc/resolv.conf"):
            m = re.match(r"\s*(?:search|domain)\s+(.+)", ln)
            if m:
                for dom in m.group(1).split():
                    add(dom, "DNS search domain")
    except OSError:
        pass
    try:
        m = re.search(r"default_realm\s*=\s*(\S+)", open("/etc/krb5.conf").read())
        if m:
            add(m.group(1), "Kerberos realm")
    except OSError:
        pass
    return list(found.values())


def _dc_hosts(domain: str) -> list[tuple[str, int]]:
    import socket
    hosts: list[tuple[str, int]] = []
    try:
        import dns.resolver
        res = dns.resolver.Resolver()
        res.lifetime = 3.0
        for name in (f"_ldap._tcp.dc._msdcs.{domain}", f"_ldap._tcp.{domain}"):
            try:
                for rr in res.resolve(name, "SRV"):
                    hosts.append((str(rr.target).rstrip("."), int(rr.port)))
            except Exception:  # noqa: BLE001 - NXDOMAIN, timeout, no resolver
                continue
            if hosts:
                break
    except ImportError:
        pass
    if not hosts:  # AD publishes the domain name itself as an A record pointing at the DCs
        try:
            socket.getaddrinfo(domain, 389)
            hosts.append((domain, 389))
        except OSError:
            pass
    return hosts


def _port_open(host: str, port: int) -> bool:
    import socket
    try:
        with socket.create_connection((host, port), timeout=1.5):
            return True
    except OSError:
        return False


def autodetect() -> list[dict]:
    """Suggest directory connection settings from this computer and from domain-joined Windows devices."""
    out = []
    for c in _domain_candidates():
        dom = c["domain"]
        dcs = _dc_hosts(dom)
        pick, ldaps = None, False
        for host, _port in dcs[:6]:
            if _port_open(host, 636):
                pick, ldaps = host, True
                break
            if pick is None and _port_open(host, 389):
                pick = host
        out.append({
            "domain": dom, "sources": c["sources"], "joined_devices": c["joined_devices"],
            "server": pick or (dcs[0][0] if dcs else ""), "reachable": bool(pick),
            "use_ssl": ldaps, "port": 636 if ldaps else 389,
            "base_dn": ",".join(f"DC={p}" for p in dom.split(".")),
            "dc_count": len(dcs),
        })
    out.sort(key=lambda x: (not x["reachable"], -x["joined_devices"], x["domain"]))
    return out
