"""Remote execution. Every managed computer runs the ITCenteral agent, so "connecting" to a device means queueing a job for
its agent and waiting for the result. Callers use `connect(device).run(script)` and `test(device)`; nothing else is needed."""
import time

from . import agent
from .agent import AgentError as ConnectError, Result  # noqa: F401 - re-exported for callers

__all__ = ["ConnectError", "Result", "connect", "test"]


class AgentConnector:
    def __init__(self, device: dict, queue: bool = False):
        self.device, self.queue = device, queue

    def run(self, script: str, timeout: int = 120, sudo: bool = False) -> Result:  # sudo is accepted for compatibility: the agent runs as root / SYSTEM
        return agent.run(self.device, script, timeout, queue=self.queue)

    def close(self) -> None:
        pass


def connect(device: dict, queue: bool = False) -> AgentConnector:
    if device.get("os_family") in agent.MOBILE:
        raise ConnectError("Phones and tablets report through the mobile check-in, not an agent that runs commands.")
    return AgentConnector(device, queue)


def test(device: dict) -> dict:
    """Round-trip a harmless command through the agent: proves the agent is running, authorised and answering."""
    t0 = time.time()
    r = connect(device).run("$env:COMPUTERNAME" if device["os_family"] == "windows" else "hostname", timeout=30)
    if not r.ok:
        raise ConnectError((r.err or r.out).strip()[:300] or "The agent returned an error")
    fresh = agent.db.one("SELECT agent_version FROM devices WHERE id=?", (device["id"],)) or {}
    return {"ok": True, "hostname": r.out.strip(), "privilege": "admin", "latency_ms": int((time.time() - t0) * 1000),
            "agent_version": fresh.get("agent_version"),
            "privilege_note": "The agent runs as SYSTEM / root, so every action works."}
