"""Operational knowledge base: remembers what was tried for which kind of incident and whether it worked."""
import json
import os
import threading
import time


class KnowledgeBase:
    def __init__(self, path=None):
        self.path, self.lock, self.entries = path, threading.Lock(), []
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    self.entries = json.load(f)
            except (OSError, ValueError):
                self.entries = []

    def record(self, cause_type, service, action, target, outcome, incident, signature, mttr_s=None):
        e = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "cause_type": cause_type, "service": service,
             "action": action, "target": target, "outcome": outcome, "incident": incident,
             "signature": sorted(signature), "mttr_s": mttr_s}
        with self.lock:
            self.entries.append(e)
            self.entries = self.entries[-500:]
            if self.path:
                os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
                tmp = self.path + ".tmp"
                with open(tmp, "w") as f:
                    json.dump(self.entries, f)
                os.replace(tmp, self.path)

    def similar(self, signature, k=3):
        sig, out = set(signature), []
        for e in self.entries:
            es = set(e["signature"])
            j = len(sig & es) / max(1, len(sig | es))
            if j >= 0.3:
                out.append({**{x: e[x] for x in ("incident", "cause_type", "service", "action", "target",
                                                 "outcome", "mttr_s")}, "similarity": round(j, 2)})
        return sorted(out, key=lambda x: -x["similarity"])[:k]

    def action_stats(self, cause_type):
        stats = {}
        for e in self.entries:
            if e["cause_type"] == cause_type:
                s = stats.setdefault(e["action"], [0, 0])
                s[0 if e["outcome"] == "success" else 1] += 1
        return stats
