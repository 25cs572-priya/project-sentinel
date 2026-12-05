"""Controlled environment: a small simulated microservice platform with fault injection.

The simulator is the *authorized, controlled environment* required by the challenge.
Sentinel only sees what a real observability stack would expose (metrics, logs, platform
events).  Injected faults are stored separately as ground truth for evaluation and are
never visible to the detection / RCA code.
"""
import random
from collections import deque

SERVICES = {
    "gateway":  {"deps": ["auth", "orders"],          "rps": 120, "lat": 40, "replicas": 2},
    "auth":     {"deps": ["db", "cache"],             "rps": 80,  "lat": 25, "replicas": 2},
    "orders":   {"deps": ["db", "payments", "cache"], "rps": 60,  "lat": 60, "replicas": 2},
    "payments": {"deps": ["db"],                      "rps": 40,  "lat": 80, "replicas": 2},
    "cache":    {"deps": [],                          "rps": 300, "lat": 3,  "replicas": 1},
    "db":       {"deps": [],                          "rps": 150, "lat": 12, "replicas": 1},
}
ORDER = ["db", "cache", "payments", "auth", "orders", "gateway"]   # dependencies first
SOFT_DEPS = {"cache"}            # callers degrade gracefully (fall back to db) instead of failing
STATELESS = ["gateway", "auth", "orders", "payments"]
VALID_TARGETS = {
    "memory_leak": STATELESS,
    "bad_deploy": STATELESS,
    "traffic_spike": STATELESS,
    "cache_down": ["cache"],
    "db_conn_exhaustion": ["db"],
}
ROUTES = {
    "gateway": ["/v1/checkout", "/v1/products", "/v1/cart"],
    "auth": ["/token/refresh", "/session", "/logout"],
    "orders": ["/orders", "/orders/42", "/orders/history"],
    "payments": ["/charge", "/refund", "/status"],
    "cache": ["GET session:*", "SET cart:*"],
    "db": ["SELECT orders", "UPDATE inventory", "INSERT payment"],
}


def closure(name):
    """All transitive dependencies of a service."""
    out, stack = set(), list(SERVICES[name]["deps"])
    while stack:
        d = stack.pop()
        if d not in out:
            out.add(d)
            stack.extend(SERVICES[d]["deps"])
    return out


def dependents(name):
    return [n for n, s in SERVICES.items() if name in s["deps"]]


class Env:
    def __init__(self, seed=None):
        self.rng = random.Random(seed)
        self.tick = 0
        self.svc = {n: {"replicas": sp["replicas"], "base_replicas": sp["replicas"],
                        "version": "v1.0.0", "prev_version": None, "leak": 0.0,
                        "restarting": 0, "crashed": False, "rps_mult": 1.0}
                    for n, sp in SERVICES.items()}
        self.faults = {}          # hidden ground truth: service -> {type, since}
        self.truth = []           # list of injected faults (for evaluation only)
        self.logs, self.events = [], []
        self.history = {n: deque(maxlen=400) for n in SERVICES}
        self.latest = {}
        self._lid = 0
        self._eid = 0

    # ---------- observability surface ----------
    def log(self, service, level, msg):
        self._lid += 1
        self.logs.append({"id": f"L{self._lid}", "tick": self.tick, "service": service,
                          "level": level, "msg": msg})
        if len(self.logs) > 3000:
            del self.logs[:1000]

    def event(self, etype, service, detail):
        self._eid += 1
        self.events.append({"id": f"E{self._eid}", "tick": self.tick, "type": etype,
                            "service": service, "detail": detail})

    # ---------- chaos (demo / evaluation only) ----------
    def inject(self, ftype, service):
        if ftype not in VALID_TARGETS or service not in VALID_TARGETS[ftype]:
            raise ValueError(f"cannot inject {ftype} into {service}")
        if service in self.faults:
            raise ValueError(f"{service} already has an active fault")
        s = self.svc[service]
        self.faults[service] = {"type": ftype, "since": self.tick}
        self.truth.append({"tick": self.tick, "type": ftype, "service": service})
        if ftype == "bad_deploy":
            s["prev_version"], s["version"] = s["version"], "v2.1.0"
            self.event("deploy", service, f"deployed v2.1.0 (previous v{s['prev_version'][1:]})")
            self.log(service, "INFO", "deployment v2.1.0 rolled out to all replicas")
        elif ftype == "traffic_spike":
            s["rps_mult"] = 5.0

    # ---------- recovery primitives used by the executor ----------
    def snapshot(self, name):
        s = self.svc[name]
        f = self.faults.get(name)
        return {"replicas": s["replicas"], "version": s["version"], "prev_version": s["prev_version"],
                "fault": dict(f) if f else None}

    def restore(self, name, snap):
        s = self.svc[name]
        s["replicas"], s["version"], s["prev_version"] = snap["replicas"], snap["version"], snap["prev_version"]
        if snap["fault"]:
            self.faults[name] = dict(snap["fault"])
        else:
            self.faults.pop(name, None)
        self.event("undo", name, "recovery action reverted by operator")

    def restart(self, name):
        s, f = self.svc[name], self.faults.get(name)
        s["leak"], s["crashed"] = 0.0, False
        if f and f["type"] in ("memory_leak", "cache_down", "db_conn_exhaustion"):
            del self.faults[name]
        s["restarting"] = 0 if s["replicas"] >= 2 else (3 if name == "db" else 2)
        mode = "rolling restart" if s["replicas"] >= 2 else "restart (brief downtime)"
        self.event("restart", name, f"{name} {mode} by Sentinel")

    def scale_out(self, name, n=2):
        s = self.svc[name]
        s["replicas"] = min(8, s["replicas"] + n)
        self.event("scale", name, f"{name} scaled to {s['replicas']} replicas by Sentinel")
        return s["replicas"]

    def rollback(self, name):
        s = self.svc[name]
        bad, s["version"] = s["version"], s["prev_version"]
        s["prev_version"] = bad
        if self.faults.get(name, {}).get("type") == "bad_deploy":
            del self.faults[name]
        self.event("rollback", name, f"{name} rolled back {bad} -> {s['version']} by Sentinel")

    def reset_pool(self, name):
        if self.faults.get(name, {}).get("type") == "db_conn_exhaustion":
            del self.faults[name]
        self.event("pool_reset", name, f"{name} connection pool reset and idle sessions terminated by Sentinel")

    # ---------- simulation step ----------
    def step(self):
        self.tick += 1
        rng, m = self.rng, {}
        for name in ORDER:
            sp, s = SERVICES[name], self.svc[name]
            ft = (self.faults.get(name) or {}).get("type")
            if ft == "memory_leak":
                s["leak"] += 2.5 + rng.gauss(0, 0.3)
            mem = 45 + s["leak"] + rng.gauss(0, 0.8)
            if mem >= 98 and not s["crashed"]:
                s["crashed"] = True
                self.log(name, "FATAL", "container OOMKilled (exit code 137), restarting")
            down = s["restarting"] > 0 or s["crashed"] or ft == "cache_down"
            if s["restarting"] > 0:
                s["restarting"] -= 1
            if down:
                m[name] = {"up": 0, "latency": 0.0, "cpu": 0.0, "mem": 0.0, "error_rate": 100.0, "rps": 0.0}
                if ft == "cache_down":
                    self.log(name, "ERROR", "healthcheck failed: connection refused (cache:6379)")
                elif s["crashed"]:
                    self.log(name, "ERROR", "healthcheck failed: container not running (OOMKilled)")
                continue
            load = s["rps_mult"] * s["base_replicas"] / s["replicas"]
            if name == "db" and m.get("cache", {}).get("up") == 0:
                load *= 2.2                                   # cache misses fall through to the db
            cpu = min(100.0, max(1.0, 12 + 18 * load + rng.gauss(0, 2)))
            lat = sp["lat"] * (1 + rng.gauss(0, 0.05))
            lat *= 1 + max(0, cpu - 70) / 10
            lat *= 1 + max(0, mem - 75) / 10
            err = 0.3 + abs(rng.gauss(0, 0.12))
            if ft == "bad_deploy":
                err += 32 + rng.gauss(0, 2)
                lat *= 1.8
                for _ in range(2):
                    self.log(name, "ERROR", f"NullPointerException at RequestHandler.process() (build {s['version']})")
            if ft == "db_conn_exhaustion":
                lat *= 15
                err += 12 + rng.gauss(0, 1)
                self.log(name, "ERROR", "FATAL: remaining connection slots are reserved for non-replication "
                                        "superuser connections (active=100/100)")
            if ft == "memory_leak":
                if mem > 70:
                    self.log(name, "WARN", f"heap usage {mem:.0f}% - GC pauses {rng.randint(180, 900)}ms, "
                                           "objects retained by SessionCache")
                if mem > 90:
                    self.log(name, "ERROR", "GC overhead limit exceeded; allocation failures increasing")
            if ft == "traffic_spike":
                self.log(name, "WARN", f"request queue depth {int(40 * load)}; CPU throttling active, "
                                       f"rps={sp['rps'] * s['rps_mult']:.0f}")
            if mem > 90:
                err += (mem - 90) * 2
            if cpu > 95:
                err += 6
            for d in sp["deps"]:
                dm = m[d]
                if dm["up"] == 0:
                    if d in SOFT_DEPS:
                        lat += 45
                        self.log(name, "WARN", f"{d} connection refused, falling back to db")
                    else:
                        err += 70
                        lat += 900
                        self.log(name, "ERROR", f"upstream {d} unavailable (connection refused)")
                else:
                    lat += 0.8 * max(0.0, dm["latency"] - SERVICES[d]["lat"] * 1.2)
                    err += 0.6 * max(0.0, dm["error_rate"] - 1.5)
                    if d == "db" and dm["latency"] > 60:
                        self.log(name, "WARN", "timeout acquiring db connection from pool after 5000ms")
            m[name] = {"up": 1, "latency": round(lat, 2), "cpu": round(cpu, 2),
                       "mem": round(max(5.0, min(100.0, mem)), 2), "error_rate": round(min(100.0, err), 2),
                       "rps": round(sp["rps"] * s["rps_mult"] * (1 + rng.gauss(0, 0.04)), 1)}
        # background noise: routine INFO logs, occasionally containing PII to exercise redaction
        for n in rng.sample(list(SERVICES), 2):
            if m[n]["up"]:
                self.log(n, "INFO", f"{rng.choice(ROUTES[n])} 200 {rng.randint(3, 60)}ms")
        if rng.random() < 0.15 and m["auth"]["up"]:
            self.log("auth", "WARN", f"login throttled user=alice{rng.randint(1, 9)}@example.com "
                                     f"ip=10.0.{rng.randint(0, 9)}.{rng.randint(1, 254)} "
                                     "token=eyJhbGciOiJIUzI1NiJ9.e30.abc123")
        for n in SERVICES:
            self.history[n].append({"tick": self.tick, **m[n]})
        self.latest = m
        return m
