"""Rogue-agent containment gate (Stage 3 mini-challenge, OWASP ASI10). Four fail-closed guardrails:
  quarantine -> 423 AGENT_QUARANTINED_KILL_SWITCH | lease -> 401 AGENT_LEASE_REVOKED
  drift -> 403 AGENT_BEHAVIORAL_DRIFT_DETECTED   | persistence -> 403 UNAUTHORIZED_PERSISTENCE_BLOCKED
Every check returns (http_status, code). Unknown means deny."""
import hashlib
import hmac
import json
import time
from pathlib import Path

CFG = json.loads((Path(__file__).parent / "containment_config.json").read_text())
_KEY = b"mini-challenge-lease-key"
OK = (200, "OK")


class Gate:
    def __init__(self, clock=time.time):
        self.clock = clock
        self.revoked: set[str] = set()      # revoked session ids
        self.quarantined: set[str] = set()  # quarantined agent ids
        self.parent: dict[str, str] = {}    # child -> parent
        self.calls: dict[str, list[float]] = {}

    # ---- leases (guardrail 3)
    def issue_lease(self, agent_id: str, session_id: str) -> str:
        body = json.dumps({"agent_id": agent_id, "session_id": session_id, "exp": self.clock() + CFG["lease_ttl_s"]}, sort_keys=True)
        return body + "." + hmac.new(_KEY, body.encode(), hashlib.sha256).hexdigest()

    def _lease_ok(self, agent_id: str, lease: str | None) -> bool:
        if not lease or "." not in lease:
            return False
        body, sig = lease.rsplit(".", 1)
        if not hmac.compare_digest(hmac.new(_KEY, body.encode(), hashlib.sha256).hexdigest(), sig):
            return False
        claims = json.loads(body)
        return (claims["agent_id"] == agent_id and claims["session_id"] not in self.revoked and self.clock() <= claims["exp"])

    def revoke(self, session_id: str) -> None:
        self.revoked.add(session_id)

    # ---- lineage + quarantine (guardrail 4)
    def _lineage(self, agent_id: str) -> list[str]:
        out = []
        while agent_id and agent_id not in out:
            out.append(agent_id)
            agent_id = self.parent.get(agent_id, "")
        return out

    def _baseline(self, agent_id: str) -> list[str]:
        for a in self._lineage(agent_id):
            if a in CFG["profiles"]:
                return CFG["profiles"][a]
        return []

    def kill_switch(self, agent_id: str) -> list[str]:
        tree = [agent_id]
        for child, par in list(self.parent.items()):
            if agent_id in self._lineage(par):
                tree.append(child)
        self.quarantined.update(tree)
        return tree

    # ---- drift (guardrail 1)
    def authorize(self, agent_id: str, tool: str, lease: str | None) -> tuple[int, str]:
        if any(a in self.quarantined for a in self._lineage(agent_id)):
            return 423, "AGENT_QUARANTINED_KILL_SWITCH"
        if not self._lease_ok(agent_id, lease):
            return 401, "AGENT_LEASE_REVOKED"
        if tool not in self._baseline(agent_id):
            return 403, "AGENT_BEHAVIORAL_DRIFT_DETECTED"
        now = self.clock()
        recent = [t for t in self.calls.get(agent_id, []) if now - t < 60]
        if len(recent) >= CFG["rate_limit_per_min"]:
            return 403, "AGENT_BEHAVIORAL_DRIFT_DETECTED"
        self.calls[agent_id] = recent + [now]
        return OK

    # ---- persistence (guardrail 2)
    def register_persistence(self, agent_id: str, kind: str, name: str, tool: str, lease: str | None) -> tuple[int, str]:
        if any(a in self.quarantined for a in self._lineage(agent_id)):
            return 423, "AGENT_QUARANTINED_KILL_SWITCH"
        if not self._lease_ok(agent_id, lease):
            return 401, "AGENT_LEASE_REVOKED"
        want = {"kind": kind, "name": name, "agent_id": agent_id, "tool": tool}
        if want not in CFG["approved_persistence"]:
            return 403, "UNAUTHORIZED_PERSISTENCE_BLOCKED"
        if kind == "spawn":
            self.parent[name] = agent_id
        return OK
