"""Roles and privileges.

Three built-in roles (viewer, technician, admin) plus any number of custom roles. Every custom role starts from viewer access
(dashboard, device list, reports) and adds the privileges ticked for it. Each privilege covers one area of the API; the
mapping from a request to its privilege is `route_priv`, so a new route is covered by its path without extra code.
Custom roles are default-deny: a request that maps to no privilege is refused unless it only needs viewer access."""
import json
import re

from . import db

# id, label, group, lowest built-in role that has it by default (2 = technician, 3 = admin)
PRIVS: list[tuple[str, str, str, int]] = [
    ("devices.manage", "Add, edit and import devices", "Devices", 2),
    ("devices.scan", "Scan devices and test connections", "Devices", 2),
    ("devices.actions", "Run standard actions (restart a service, lock the screen…)", "Devices", 2),
    ("devices.admin_actions", "Run scripts, reboot, install updates, remediate", "Devices", 3),
    ("software.manage", "Update or uninstall software on a device", "Devices", 3),
    ("devices.delete", "Delete devices", "Devices", 3),
    ("credentials.view", "See the list of saved credentials", "Credentials", 2),
    ("credentials.manage", "Add and delete credentials", "Credentials", 3),
    ("security.manage", "Change the status of vulnerability findings", "Security", 2),
    ("deploy.manage", "Create packages and deploy software", "Deployment", 3),
    ("jobs.manage", "Create and change scheduled jobs", "Operations", 3),
    ("mdm.manage", "Manage mobile / compliance policies", "Operations", 3),
    ("network.manage", "Run discovery, adopt assets, manage monitors", "Network", 2),
    ("server.manage", "Server management: backups, uptime, database health", "Operations", 3),
    ("ad.view", "View Active Directory", "Active Directory", 2),
    ("ad.act", "Unlock, disable and reset accounts in Active Directory", "Active Directory", 2),
    ("ad.directory", "Create, edit and delete Active Directory users and groups", "Active Directory", 3),
    ("ad.manage", "Configure Active Directory and change group membership", "Active Directory", 3),
    ("kb.edit", "Write and edit knowledge base articles", "Knowledge", 2),
    ("docs.edit", "Write and edit documentation pages", "Knowledge", 2),
    ("docs.manage", "Manage documentation spaces, settings and publishing", "Knowledge", 3),
    ("helpdesk.manage", "Work tickets and comments", "Helpdesk", 2),
    ("helpdesk.delete", "Delete tickets", "Helpdesk", 3),
    ("workflows.run", "Start workflows and answer approval steps", "Workflows", 2),
    ("workflows.manage", "Create, edit and delete workflows", "Workflows", 3),
    ("plugins.use", "Use plugin pages and actions", "Plugins", 2),
    ("audit.view", "Read the audit log", "Administration", 3),
    ("users.manage", "Manage users and roles", "Administration", 3),
    ("settings.manage", "Change settings, plugins, updates and enrolment", "Administration", 3),
]
PRIV_IDS = {p[0] for p in PRIVS}
BUILTIN = {"viewer": 1, "technician": 2, "admin": 3}
RANK_DESC = {1: "Read-only access", 2: "Day-to-day technician work", 3: "Everything, including settings and users"}


def builtin_privs(role: str) -> set:
    lvl = BUILTIN[role]
    return {p[0] for p in PRIVS if p[3] <= lvl}


_RULES: list[tuple[str, dict]] = []


def _r(pattern: str, **by_method) -> None:
    _RULES.append((re.compile(pattern), by_method))


_r(r"^/api/devices/\d+/actions/", ANY="devices.actions")
_r(r"^/api/devices/\d+/(script|remediate|clear-hostkey)", ANY="devices.admin_actions")
_r(r"^/api/devices/\d+/software/action", ANY="software.manage")
_r(r"^/api/devices/\d+/(scan|test|mobile-token|posture)", ANY="devices.scan")
_r(r"^/api/scan/", ANY="devices.scan")
_r(r"^/api/devices", DELETE="devices.delete", ANY="devices.manage")
_r(r"^/api/credentials", GET="credentials.view", ANY="credentials.manage")
_r(r"^/api/vulns", ANY="security.manage")
_r(r"^/api/(deployments|packages)", ANY="deploy.manage")
_r(r"^/api/jobs", ANY="jobs.manage")
_r(r"^/api/mdm", ANY="mdm.manage")
_r(r"^/api/kb", ANY="kb.edit")
_r(r"^/api/docs/(settings|spaces/\d+/publish)", ANY="docs.manage")
_r(r"^/api/docs/spaces", ANY="docs.manage")
_r(r"^/api/docs", ANY="docs.edit")
_r(r"^/api/tickets", DELETE="helpdesk.delete", ANY="helpdesk.manage")
_r(r"^/api/network", ANY="network.manage")
_r(r"^/api/ad/users/[^/]+/action", ANY="ad.act")
_r(r"^/api/ad/(config|autodetect|test|groups/membership|audit)", ANY="ad.manage")
_r(r"^/api/ad/(users|groups)(/[^/]+)?$", GET="ad.view", ANY="ad.directory")
_r(r"^/api/ad", ANY="ad.view")
_r(r"^/api/audit", ANY="audit.view")
_r(r"^/api/(users|roles)", ANY="users.manage")
_r(r"^/api/server/(health|uptime|db|prune|backups)", ANY="server.manage")
_r(r"^/api/terminal", ANY="devices.admin_actions")
_r(r"^/api/certs/(\d+/renew|renew-expiring|settings)", ANY="devices.admin_actions")
_r(r"^/api/certs", GET="devices.scan", ANY="devices.scan")
_r(r"^/api/workflows/runs/\d+/(approve|reject|cancel|rerun)", ANY="workflows.run")
_r(r"^/api/workflows/\d+/run", ANY="workflows.run")
_r(r"^/api/workflows", GET="workflows.run", ANY="workflows.manage")
_r(r"^/api/x/", ANY="plugins.use")


def route_priv(method: str, path: str) -> str:
    """The privilege a request needs; anything not listed (settings, updates, plugins, enrolment, hooks…) needs settings.manage."""
    for rx, by in _RULES:
        if rx.match(path):
            return by.get(method) or by["ANY"]
    return "settings.manage"


def custom_role(name: str) -> dict | None:
    r = db.one("SELECT * FROM roles WHERE name=?", (name,))
    if r:
        try:
            r["privs"] = [p for p in json.loads(r["privs"] or "[]") if p in PRIV_IDS]
        except ValueError:
            r["privs"] = []
    return r


def privs_of(role: str) -> set:
    if role in BUILTIN:
        return builtin_privs(role)
    r = custom_role(role)
    return set(r["privs"]) if r else set()


def allows(user: dict, need: str, method: str, path: str) -> bool:
    """May this user make this request? `need` is the built-in role the route was written for."""
    role = user["role"]
    if role in BUILTIN:
        return BUILTIN[role] >= BUILTIN[need]
    if BUILTIN[need] <= 1:
        return custom_role(role) is not None
    return route_priv(method, path) in privs_of(role)


def has(user: dict, priv: str) -> bool:
    return priv in privs_of(user["role"])


def effective_level(role: str) -> int:
    """For the UI's coarse show/hide: 3 when the role can manage settings and users, 2 when it can manage devices, else 1."""
    if role in BUILTIN:
        return BUILTIN[role]
    p = privs_of(role)
    return 3 if {"settings.manage", "users.manage"} <= p else 2 if "devices.manage" in p else 1


def is_valid_role(name: str) -> bool:
    return name in BUILTIN or custom_role(name) is not None
