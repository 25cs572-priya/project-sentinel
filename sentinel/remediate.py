"""Remediation: action catalogue, risk policy / approval gates, executor, undo, audit trail."""
import json
import os
import threading
import time

from .sim import STATELESS

RISK_HIGH_STATEFUL = {"db"}
CATALOG = {
    "restart_service": "Restart service (rolling when >=2 replicas)",
    "scale_out": "Scale out by 2 replicas (max 8)",
    "rollback_deployment": "Roll back to the previous known-good version",
    "reset_connection_pool": "Reset connection pool / terminate idle sessions (db only)",
}


def action_risk(action, target):
    if action == "rollback_deployment" or (action == "restart_service" and target in RISK_HIGH_STATEFUL):
        return "high"
    return "low"


def validate_action(action, target, env):
    if action not in CATALOG:
        return False, "action is not in the allow-list"
    if target not in env.svc:
        return False, "unknown target"
    s = env.svc[target]
    if action == "scale_out" and (target not in STATELESS or s["replicas"] >= 8):
        return False, "target cannot be scaled (stateful or at max replicas)"
    if action == "rollback_deployment" and (not s["prev_version"] or s["version"] == s["prev_version"]):
        return False, "no previous version to roll back to"
    if action == "reset_connection_pool" and target != "db":
        return False, "connection pool reset only applies to db"
    return True, ""


def workflow_for(action, target, env):
    s = env.svc[target]
    if action == "restart_service":
        roll = s["replicas"] >= 2
        return [f"Pre-check: {target} runs {s['replicas']} replica(s) - " +
                ("rolling restart, no downtime expected" if roll else "single instance, brief downtime expected"),
                f"Restart {target}", "Wait for health checks to pass",
                "Verify: affected alerts stay clear for 2 consecutive checks",
                "If unhealthy: try the next alternative or escalate to on-call"]
    if action == "scale_out":
        return [f"Pre-check: {target} at {s['replicas']} replicas", f"Scale to {min(8, s['replicas'] + 2)} replicas",
                "Wait for new replicas to become ready", "Verify CPU and latency return to baseline",
                "Undo path: scale back in"]
    if action == "rollback_deployment":
        return [f"Pre-check: {target} runs {s['version']}, last good is {s['prev_version']}",
                f"Roll back {target} to {s['prev_version']}", "Wait for rollout to complete",
                "Verify error rate and latency return to baseline", "Undo path: redeploy the rolled-back version"]
    return ["Pre-check: db connection slots exhausted", "Terminate idle / leaked sessions and reset the pool",
            "Verify callers can acquire connections again", "No restart needed - avoids db downtime"]


class SimExecutor:
    """Executes recovery actions against the controlled environment (the simulator)."""
    def __init__(self, env):
        self.env = env

    def execute(self, action, target):
        snap = self.env.snapshot(target)
        if action == "restart_service":
            self.env.restart(target)
        elif action == "scale_out":
            self.env.scale_out(target)
        elif action == "rollback_deployment":
            self.env.rollback(target)
        elif action == "reset_connection_pool":
            self.env.reset_pool(target)
        return {"snapshot": snap, "detail": CATALOG[action]}

    def undo(self, target, snap):
        self.env.restore(target, snap)


class Policy:
    def __init__(self, min_conf=0.5, max_per_incident=3, max_per_service=3, window_ticks=60):
        self.min_conf, self.max_per_incident = min_conf, max_per_incident
        self.max_per_service, self.window = max_per_service, window_ticks

    def decide(self, mode, action, target, risk, rca, inc, executed, tick):
        if mode == "observe":
            return {"allowed": False, "needs_approval": False, "reasons": ["observe mode: recommendations only"]}
        if sum(1 for a in executed if a["incident"] == inc["id"]) >= self.max_per_incident:
            return {"allowed": False, "needs_approval": False, "reasons": ["max actions per incident reached"]}
        if sum(1 for a in executed if a["target"] == target and tick - a["executed_tick"] <= self.window) \
                >= self.max_per_service:
            return {"allowed": False, "needs_approval": False,
                    "reasons": [f"circuit breaker: too many recent actions on {target}"]}
        why = []
        if mode == "assist":
            why.append("assist mode: every action needs human approval")
        if risk == "high":
            why.append("high-risk action requires human approval")
        if rca.get("confidence", 0) < self.min_conf:
            why.append(f"confidence {rca.get('confidence')} below {self.min_conf}")
        if rca.get("requires_approval"):
            why.append("AI diagnosis and rule-based cross-check disagree")
        return {"allowed": True, "needs_approval": bool(why), "reasons": why or ["low risk, high confidence: autonomous"]}


class AuditLog:
    def __init__(self, path=None):
        self.path, self.entries, self.lock = path, [], threading.Lock()
        if path:
            os.makedirs(os.path.dirname(path) or ".", exist_ok=True)

    def add(self, actor, event, incident=None, **details):
        e = {"ts": time.strftime("%H:%M:%S"), "actor": actor, "event": event, "incident": incident, **details}
        with self.lock:
            self.entries.append(e)
            self.entries = self.entries[-500:]
            if self.path:
                try:
                    with open(self.path, "a") as f:
                        f.write(json.dumps(e) + "\n")
                except OSError:
                    pass
