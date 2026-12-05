"""Anomaly detection: self-calibrating statistical baselines + SLO-style floors + forecasting.

Why hybrid?  A pure z-score fires on harmless wiggles; a pure threshold misses slow burns.
An alert needs (a) a large statistical deviation from the service's *own* learned baseline,
(b) a minimum absolute change that matters operationally, and (c) persistence over several
ticks.  Memory is additionally trend-forecast so Sentinel can act *before* an OOM crash.
"""
import math
from collections import deque

ALERT_METRICS = ["latency", "cpu", "mem", "error_rate"]
TRACK = ALERT_METRICS + ["rps"]          # rps is tracked as context only


def min_delta(metric, mean):
    return {"latency": max(0.5 * mean, 10.0), "cpu": 40.0, "mem": 20.0, "error_rate": 2.0}[metric]


class Baseline:
    def __init__(self, metric, warmup):
        self.metric, self.warmup = metric, warmup
        self.n, self.mean, self.m2, self.var = 0, 0.0, 0.0, None

    def update(self, x):
        if self.n < self.warmup:                      # Welford during warm-up
            self.n += 1
            d = x - self.mean
            self.mean += d / self.n
            self.m2 += d * (x - self.mean)
            if self.n == self.warmup:
                self.var = self.m2 / (self.n - 1)
        else:                                         # slow EWMA afterwards, only on normal samples
            a = 0.02
            d = x - self.mean
            self.mean += a * d
            self.var = (1 - a) * (self.var + a * d * d)

    @property
    def ready(self):
        return self.n >= self.warmup

    @property
    def std(self):
        floor = {"latency": max(0.3, 0.03 * self.mean), "cpu": 1.5, "mem": 1.0,
                 "error_rate": 0.15, "rps": 1.0}[self.metric]
        return max(math.sqrt(self.var or 0.0), floor)


class Detector:
    def __init__(self, spt=10, warmup=30, z=4.0, consecutive=3, clear_after=3):
        self.spt, self.warmup, self.z = spt, warmup, z
        self.consecutive, self.clear_after = consecutive, clear_after
        self.base, self.cnt, self.ok = {}, {}, {}
        self.active, self.alerts, self.by_id = {}, [], {}
        self.suppress_until = {}
        self.memwin = {}
        self._seq = 0

    def suppress(self, service, until_tick):
        """Planned maintenance (e.g. Sentinel's own restart): do not raise *new* alerts for a few ticks."""
        self.suppress_until[service] = until_tick

    def _raise(self, tick, svc, metric, value, base, z, severity, msg, onset):
        self._seq += 1
        a = {"id": f"A{self._seq}", "tick": tick, "onset_tick": onset, "service": svc, "metric": metric,
             "value": round(value, 2), "baseline": round(base, 2), "z": round(z, 1),
             "severity": severity, "message": msg, "status": "active", "resolved_tick": None}
        self.alerts.append(a)
        self.by_id[a["id"]] = a
        self.active[(svc, metric)] = a
        return a

    def _resolve(self, key, tick):
        a = self.active.pop(key)
        a["status"], a["resolved_tick"] = "resolved", tick

    def _normal_tick(self, key, tick):
        """Count consecutive healthy ticks for an active alert; resolve after `clear_after`."""
        if key in self.active:
            self.ok[key] = self.ok.get(key, 0) + 1
            if self.ok[key] >= self.clear_after:
                self._resolve(key, tick)

    def ingest(self, tick, metrics):
        new = []
        for svc, m in metrics.items():
            key = (svc, "up")
            if m["up"] == 0:                           # hard-down: freeze all other metrics
                self.cnt[key] = self.cnt.get(key, 0) + 1
                self.ok[key] = 0
                self.memwin.setdefault(svc, deque(maxlen=6)).clear()
                if self.cnt[key] >= 2 and key not in self.active and tick > self.suppress_until.get(svc, 0):
                    new.append(self._raise(tick, svc, "up", 0, 1, 0.0, "critical",
                                           f"{svc} is down: health checks failing", tick - self.cnt[key] + 1))
                continue
            self.cnt[key] = 0
            self._normal_tick(key, tick)
            for met in TRACK:
                k = (svc, met)
                b = self.base.setdefault(k, Baseline(met, self.warmup))
                v = m[met]
                if not b.ready:
                    b.update(v)
                    continue
                z, delta = (v - b.mean) / b.std, v - b.mean
                if met == "rps":
                    if z < 2.5:
                        b.update(v)
                    continue
                if z >= self.z and delta >= min_delta(met, b.mean):
                    self.cnt[k] = self.cnt.get(k, 0) + 1
                    self.ok[k] = 0
                    if k in self.active:
                        self.active[k]["value"] = round(v, 2)
                    elif self.cnt[k] >= self.consecutive and tick > self.suppress_until.get(svc, 0):
                        crit = ((met == "error_rate" and v >= 20) or (met == "latency" and v >= 4 * b.mean)
                                or (met == "cpu" and v >= 95) or (met == "mem" and v >= 90))
                        new.append(self._raise(
                            tick, svc, met, v, b.mean, z, "critical" if crit else "warning",
                            f"{svc} {met} {v:.1f} vs baseline {b.mean:.1f} (z={z:.1f})",
                            tick - self.cnt[k] + 1))
                else:
                    self.cnt[k] = 0
                    if z < 2.5:
                        b.update(v)
                    self._normal_tick(k, tick)
            new += self._forecast(tick, svc, m)
        return new

    def _forecast(self, tick, svc, m):
        """Predictive detection: least-squares slope of memory over the last 6 ticks."""
        win = self.memwin.setdefault(svc, deque(maxlen=6))
        win.append(m["mem"])
        key = (svc, "mem_forecast")
        cond, slope, eta = False, 0.0, 0.0
        if len(win) == 6:
            ybar = sum(win) / 6
            slope = sum((i - 2.5) * (y - ybar) for i, y in enumerate(win)) / 17.5
            cond = slope >= 1.2 and m["mem"] >= 55
            eta = (100 - m["mem"]) / slope if slope > 0 else 1e9
            cond = cond and eta <= 30
        out = []
        if cond:
            self.cnt[key] = self.cnt.get(key, 0) + 1
            self.ok[key] = 0
            if key not in self.active and self.cnt[key] >= 2 and tick > self.suppress_until.get(svc, 0):
                out.append(self._raise(
                    tick, svc, "mem_forecast", eta * self.spt, 0, 0.0, "warning",
                    f"{svc} memory rising {slope:.1f}%/tick; projected exhaustion in ~{eta * self.spt:.0f}s",
                    tick - self.cnt[key] + 1))
        else:
            self.cnt[key] = 0
            self._normal_tick(key, tick)
        return out
