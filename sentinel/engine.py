"""Sentinel engine: the agentic loop  detect -> correlate -> diagnose -> decide -> act -> verify -> learn."""
import os
import threading
import time

from . import rca as rcamod
from .detect import Detector
from .kb import KnowledgeBase
from .llm import LLMClient
from .remediate import (AuditLog, Policy, SimExecutor, action_risk, validate_action, workflow_for, CATALOG)
from .sim import SERVICES, Env, closure

TERMINAL = {"resolved", "escalated", "merged"}


def fmt_s(s):
    s = int(s)
    return f"{s // 60}m {s % 60:02d}s" if s >= 60 else f"{s}s"


def related(a, b):
    return a == b or a in closure(b) or b in closure(a)


class Engine:
    def __init__(self, seed=None, data_dir=None, llm=None, mode="auto", rca_async=True, spt=10,
                 manual_baseline_s=1500, warmup=35, persist=True):
        self.spt, self.manual_baseline_s, self.mode, self.rca_async = spt, manual_baseline_s, mode, rca_async
        self.llm = llm if llm is not None else LLMClient()
        self.data_dir = data_dir or os.environ.get("SENTINEL_DATA", "data")
        self.kb = KnowledgeBase(os.path.join(self.data_dir, "kb.json") if persist else None)
        self.audit = AuditLog(os.path.join(self.data_dir, "audit.jsonl") if persist else None)
        self.policy, self.seed, self.lock = Policy(), seed, threading.RLock()
        self.last_tick_time = time.time()
        self._init_runtime(warmup)

    def _init_runtime(self, warmup):
        self.env = Env(self.seed)
        self.det = Detector(spt=self.spt)
        self.exec = SimExecutor(self.env)
        self.incidents, self.actions = {}, {}
        self.inc_seq = self.act_seq = 0
        for _ in range(warmup):                       # learn baselines before going live
            self.det.ingest(self.env.tick + 1, self.env.step())

    def reset(self, seed=None):
        with self.lock:
            self.seed = seed
            self._init_runtime(35)
            self.audit.add("system", "environment reset")

    # ------------------------------------------------------------------ main loop
    def tick(self):
        with self.lock:
            m = self.env.step()
            self.last_tick_time = time.time()
            for a in self.det.ingest(self.env.tick, m):
                self._on_alert(a)
            for inc in list(self.incidents.values()):
                if inc["status"] not in TERMINAL:
                    self._advance(inc)

    def _log(self, inc, kind, text):
        inc["timeline"].append({"tick": self.env.tick, "t": (self.env.tick - inc["opened_tick"]) * self.spt,
                                "kind": kind, "text": text})

    # ------------------------------------------------------------------ correlation
    def _on_alert(self, a):
        openi = [i for i in self.incidents.values() if i["status"] not in ("resolved", "merged") and (
            i["status"] != "escalated" or self.env.tick - i.get("escalated_tick", 0) <= 60)]
        targets = [i for i in openi if any(related(a["service"], s) for s in i["services"])]
        if not targets:
            self.inc_seq += 1
            inc = {"id": f"INC-{self.inc_seq:03d}", "title": f"{a['service']}: {a['metric']} anomaly",
                   "status": "investigating", "severity": a["severity"], "opened_tick": self.env.tick,
                   "first_alert_tick": a["onset_tick"], "services": [a["service"]], "alerts": [a["id"]],
                   "rca": None, "tried": [], "timeline": [], "analysis_due": self.env.tick + 3,
                   "resolved_tick": None, "mttr_s": None, "resolution": None, "approvals": 0,
                   "pending_action": None, "verify": None, "human_touch": False}
            self.incidents[inc["id"]] = inc
            self._log(inc, "detect", f"Anomaly detected: {a['message']}")
            self.audit.add("sentinel", "incident opened", inc["id"], alert=a["id"], tick=self.env.tick)
            return
        inc = targets[0]
        for other in targets[1:]:                      # one alert bridges two incidents -> same incident
            inc["services"] += [s for s in other["services"] if s not in inc["services"]]
            inc["alerts"] += other["alerts"]
            other["status"], other["merged_into"] = "merged", inc["id"]
            self._log(inc, "correlate", f"Merged {other['id']} into this incident (shared dependency chain)")
        inc["alerts"].append(a["id"])
        if a["service"] not in inc["services"]:
            inc["services"].append(a["service"])
        if a["severity"] == "critical":
            inc["severity"] = "critical"
        self._log(inc, "correlate", f"Correlated alert: {a['message']}")

    # ------------------------------------------------------------------ incident state machine
    def _advance(self, inc):
        st, t = inc["status"], self.env.tick
        alerts = [self.det.by_id[i] for i in inc["alerts"]]
        if st in ("investigating", "awaiting_approval") and all(a["status"] == "resolved" for a in alerts):
            return self._resolve(inc, "self-recovered before any action was needed (transient)")
        if st == "investigating" and t >= inc["analysis_due"]:
            self._start_rca(inc)
        elif st == "diagnosing" and "_rca_result" in inc:
            self._finish_rca(inc)
        elif st == "verifying":
            self._verify(inc)

    def _start_rca(self, inc):
        inc["status"] = "diagnosing"
        self._log(inc, "investigate", "Collecting metrics, logs, events and dependency context; "
                  f"{'asking the LLM to diagnose' if self.llm.enabled else 'running rule-based analyser'}")
        bundle = rcamod.build_bundle(self.env, self.det, inc, self.kb, self.spt)

        def work():
            try:
                res = rcamod.finalize(rcamod.analyze(bundle, self.llm, self.kb), bundle)
            except Exception as e:                      # never let analysis crash the loop
                res = {"error": f"{type(e).__name__}: {e}"}
            with self.lock:
                inc["_rca_result"] = res
        if self.rca_async:
            threading.Thread(target=work, daemon=True).start()
        else:
            work()

    def _finish_rca(self, inc):
        res = inc.pop("_rca_result")
        if "error" in res:
            self._log(inc, "diagnose", f"Diagnosis failed: {res['error']}")
            return self._escalate(inc, "automated diagnosis failed")
        inc["rca"] = res
        inc["title"] = f"{res['root_cause_service']}: {res['cause_type'].replace('_', ' ')}"
        extra = f" ({res['engine']})"
        if res.get("llm_error"):
            extra += f" - LLM unavailable: {res['llm_error']}"
        self._log(inc, "diagnose", f"Root cause: {res['root_cause_service']} / {res['cause_type']} "
                  f"(confidence {res['confidence']:.0%}){extra}")
        if res.get("cross_check") and not res["cross_check"]["agrees"]:
            self._log(inc, "guard", f"AI and rule-based analyser disagree (rules say {res['cross_check']['rules_root']}); "
                      "any action will need human approval")
        self.audit.add("sentinel", "diagnosis", inc["id"], root=res["root_cause_service"], cause=res["cause_type"],
                       confidence=res["confidence"], source=res["source"], redactions=res["redactions"])
        self._next_action(inc)

    def _next_action(self, inc, primaries_only=False):
        seen_targets = set()
        for ra in inc["rca"]["recommended_actions"]:
            first_for_target = ra["target"] not in seen_targets
            seen_targets.add(ra["target"])
            if [ra["action"], ra["target"]] in inc["tried"]:
                continue
            if primaries_only and not first_for_target:
                continue
            ok, why = validate_action(ra["action"], ra["target"], self.env)
            if not ok:
                inc["tried"].append([ra["action"], ra["target"]])
                self._log(inc, "guard", f"Skipped {ra['action']} on {ra['target']}: {why}")
                continue
            return self._propose(inc, ra)
        if primaries_only:
            return False
        self._escalate(inc, "no further safe recovery actions available")

    def _propose(self, inc, ra):
        a, tg = ra["action"], ra["target"]
        risk = action_risk(a, tg)
        dec = self.policy.decide(self.mode, a, tg, risk, inc["rca"],
                                 inc, [x for x in self.actions.values() if x.get("executed_tick") is not None],
                                 self.env.tick)
        self.act_seq += 1
        act = {"id": f"ACT-{self.act_seq:03d}", "incident": inc["id"], "action": a, "target": tg, "risk": risk,
               "reason": ra.get("reason", ""), "policy": dec, "status": "proposed", "workflow": workflow_for(a, tg, self.env),
               "created_tick": self.env.tick, "executed_tick": None, "snapshot": None, "actor": None,
               "undoable": a in ("scale_out", "rollback_deployment")}
        self.actions[act["id"]] = act
        inc["tried"].append([a, tg])
        self._log(inc, "plan", f"Recommended: {a} on {tg} ({risk} risk) - {ra.get('reason', '')}")
        if not dec["allowed"]:
            act["status"] = "blocked"
            self._log(inc, "guard", f"Not executed: {'; '.join(dec['reasons'])}")
            self.audit.add("sentinel", "action blocked", inc["id"], action=a, target=tg, reasons=dec["reasons"])
            return self._escalate(inc, "; ".join(dec["reasons"]))
        if dec["needs_approval"]:
            act["status"], inc["status"], inc["pending_action"] = "pending_approval", "awaiting_approval", act["id"]
            self._log(inc, "approval", f"Waiting for human approval: {'; '.join(dec['reasons'])}")
            self.audit.add("sentinel", "approval requested", inc["id"], action=a, target=tg, reasons=dec["reasons"])
            return
        self._execute(inc, act, "sentinel (autonomous)")

    def _execute(self, inc, act, actor):
        res = self.exec.execute(act["action"], act["target"])
        t = self.env.tick
        act.update(status="executed", executed_tick=t, snapshot=res["snapshot"], actor=actor)
        if act["action"] == "restart_service":
            self.det.suppress(act["target"], t + 4)
        inc["status"], inc["pending_action"] = "verifying", None
        inc["verify"] = {"start": t, "streak": 0, "deadline": t + 30, "action": act["id"]}
        self._log(inc, "execute", f"Executed {act['action']} on {act['target']} by {actor}")
        self.audit.add(actor, "action executed", inc["id"], action=act["action"], target=act["target"], tick=t)

    def _verify(self, inc):
        v, t = inc["verify"], self.env.tick
        if t - v["start"] < 2:
            return
        act = self.actions[v["action"]]
        active = [a for a in (self.det.by_id[i] for i in inc["alerts"]) if a["status"] == "active"]
        mine = [a for a in active if a["service"] == act["target"]]
        if not v.get("local_ok"):                      # did the action fix the service it was applied to?
            v["local"] = 0 if mine else v.get("local", 0) + 1
            if v["local"] >= 2:
                v["local_ok"] = True
                act["status"] = "succeeded"
                self._record_kb(inc, act, "success")
                self._log(inc, "verify", f"{act['action']} effective: {act['target']} is healthy again")
        v["streak"] = 0 if active else v["streak"] + 1
        if v.get("local_ok"):
            if v["streak"] >= 2:
                self._log(inc, "verify", "Recovery verified: all related alerts cleared and stayed clear")
                return self._resolve(inc, f"recovered via {act['action']} on {act['target']}")
            if active and self._next_action(inc, primaries_only=True) is not False:
                return                                 # another independent root cause: handled next
            if t > v["deadline"]:
                return self._escalate(inc, "partially recovered: related alerts are still active")
        elif t > v["deadline"]:
            act["status"] = "failed"
            self._record_kb(inc, act, "failure")
            self._log(inc, "verify", f"Recovery NOT verified: {len(mine)} alert(s) on {act['target']} still active "
                      f"after {act['action']}")
            self.audit.add("sentinel", "recovery failed", inc["id"], action=act["action"], target=act["target"])
            self._next_action(inc)

    def _record_kb(self, inc, act, outcome):
        sig = {f"{self.det.by_id[i]['service']}.{self.det.by_id[i]['metric']}" for i in inc["alerts"]}
        mttr = (self.env.tick - inc["first_alert_tick"]) * self.spt if outcome == "success" else None
        self.kb.record(inc["rca"]["cause_type"], inc["rca"]["root_cause_service"], act["action"], act["target"],
                       outcome, inc["id"], sig, mttr)

    def _resolve(self, inc, how):
        inc["status"], inc["resolution"], inc["resolved_tick"] = "resolved", how, self.env.tick
        inc["mttr_s"] = (self.env.tick - inc["first_alert_tick"]) * self.spt
        self._log(inc, "resolve", f"Incident resolved: {how} (MTTR {fmt_s(inc['mttr_s'])})")
        self.audit.add("sentinel", "incident resolved", inc["id"], how=how, mttr_s=inc["mttr_s"])

    def _escalate(self, inc, why):
        inc["status"], inc["resolution"], inc["escalated_tick"] = "escalated", f"escalated to on-call: {why}", self.env.tick
        self._log(inc, "escalate", f"Escalated to on-call engineer: {why}. Full diagnosis attached to the incident.")
        self.audit.add("sentinel", "escalated", inc["id"], why=why)

    # ------------------------------------------------------------------ human controls
    def approve(self, iid, who="operator"):
        with self.lock:
            inc = self.incidents[iid]
            if inc["status"] != "awaiting_approval":
                raise ValueError("incident is not waiting for approval")
            act = self.actions[inc["pending_action"]]
            inc["approvals"] += 1
            inc["human_touch"] = True
            self._log(inc, "approval", f"Approved by {who}")
            self._execute(inc, act, f"human:{who}")

    def reject(self, iid, who="operator"):
        with self.lock:
            inc = self.incidents[iid]
            if inc["status"] != "awaiting_approval":
                raise ValueError("incident is not waiting for approval")
            act = self.actions[inc["pending_action"]]
            act["status"], inc["pending_action"], inc["human_touch"] = "rejected", None, True
            self._log(inc, "approval", f"Rejected by {who}; trying next alternative")
            self.audit.add(f"human:{who}", "action rejected", iid, action=act["action"], target=act["target"])
            inc["status"] = "diagnosing"
            self._next_action(inc)

    def undo(self, action_id, who="operator"):
        with self.lock:
            act = self.actions[action_id]
            if not act["undoable"] or act["status"] not in ("executed", "succeeded") or not act["snapshot"]:
                raise ValueError("this action cannot be undone")
            self.exec.undo(act["target"], act["snapshot"])
            act["status"] = "undone"
            inc = self.incidents[act["incident"]]
            self._log(inc, "undo", f"{act['action']} on {act['target']} reverted by {who}")
            self.audit.add(f"human:{who}", "action undone", inc["id"], action=act["action"], target=act["target"])

    def inject(self, ftype, service):
        with self.lock:
            self.env.inject(ftype, service)
            self.audit.add("demo", "fault injected (chaos console)", None, fault=ftype, service=service,
                           tick=self.env.tick)

    def set_mode(self, mode):
        if mode not in ("auto", "assist", "observe"):
            raise ValueError("mode must be auto, assist or observe")
        with self.lock:
            self.mode = mode
            self.audit.add("operator", f"autonomy mode set to {mode}")

    # ------------------------------------------------------------------ views
    def _public(self, inc):
        d = {k: v for k, v in inc.items() if not k.startswith("_")}
        d["actions"] = [{k: v for k, v in a.items() if k != "snapshot"}
                        for a in self.actions.values() if a["incident"] == inc["id"]]
        d["alert_details"] = [self.det.by_id[i] for i in inc["alerts"]]
        return d

    def incident(self, iid):
        with self.lock:
            return self._public(self.incidents[iid])

    def stats(self):
        done = [i for i in self.incidents.values() if i["status"] == "resolved" and i["mttr_s"] is not None]
        acted = [i for i in done if any(a["incident"] == i["id"] and a["status"] in ("succeeded", "undone")
                                        for a in self.actions.values())]
        avg = sum(i["mttr_s"] for i in acted) / len(acted) if acted else None
        return {"incidents": sum(1 for i in self.incidents.values() if i["status"] != "merged"),
                "open": sum(1 for i in self.incidents.values() if i["status"] not in TERMINAL),
                "resolved": len(done), "auto_resolved": sum(1 for i in acted if not i["human_touch"]),
                "escalated": sum(1 for i in self.incidents.values() if i["status"] == "escalated"),
                "avg_mttr_s": avg, "manual_baseline_s": self.manual_baseline_s,
                "mttr_reduction": (1 - avg / self.manual_baseline_s) if avg is not None else None,
                "kb_entries": len(self.kb.entries)}

    def state(self):
        with self.lock:
            services = {}
            for n, sp in SERVICES.items():
                al = [a for a in self.det.active.values() if a["service"] == n]
                last = self.env.latest.get(n, {})
                status = ("down" if last.get("up") == 0 else "critical" if any(a["severity"] == "critical" for a in al)
                          else "degraded" if al else "healthy")
                services[n] = {"deps": sp["deps"], "metrics": last, "status": status, "alerts": [a["id"] for a in al],
                               "version": self.env.svc[n]["version"], "replicas": self.env.svc[n]["replicas"],
                               "baseline": {m: round(self.det.base[(n, m)].mean, 1) for m in
                                            ("latency", "cpu", "mem", "error_rate") if (n, m) in self.det.base}}
            incs = sorted((i for i in self.incidents.values() if i["status"] != "merged"),
                          key=lambda i: i["opened_tick"], reverse=True)
            logs = [{**l, "msg": rcamod.redact(l["msg"])[0]} for l in self.env.logs[-40:]]
            return {"tick": self.env.tick, "mode": self.mode, "spt": self.spt, "services": services,
                    "alerts": list(self.det.active.values()), "stats": self.stats(), "logs": logs,
                    "audit": self.audit.entries[-25:],
                    "incidents": [{k: i[k] for k in ("id", "title", "status", "severity", "opened_tick", "services",
                                                      "mttr_s", "resolution")} for i in incs],
                    "ai": {"enabled": self.llm.enabled, "model": self.llm.model if self.llm.enabled else None},
                    "catalog": CATALOG}

    def series(self, n=90):
        with self.lock:
            return {s: [h for h in list(self.env.history[s])[-n:]] for s in SERVICES}

    def report(self, iid):
        with self.lock:
            inc = self.incidents[iid]
            r = inc["rca"] or {}
            L = [f"# Incident report {inc['id']}: {inc['title']}", "",
                 f"- **Status:** {inc['status']}  |  **Severity:** {inc['severity']}",
                 f"- **Services involved:** {', '.join(inc['services'])}",
                 f"- **MTTR:** {fmt_s(inc['mttr_s']) if inc['mttr_s'] is not None else 'n/a'} "
                 f"(manual baseline assumption {fmt_s(self.manual_baseline_s)})",
                 f"- **Resolution:** {inc['resolution'] or 'in progress'}", ""]
            if r:
                L += ["## Root cause", f"**{r['root_cause_service']} / {r['cause_type']}** "
                      f"(confidence {r['confidence']:.0%}, analysed by {r['engine']})", "", r["summary"], "",
                      "### Evidence"]
                L += [f"- {e['claim']}  `[{e['ref']}]` - {r['ref_text'].get(e['ref'], '')}" for e in r["evidence"]]
                L += ["", f"Sensitive values redacted before analysis: {r['redactions']}", ""]
            L += ["## Actions"]
            for a in self.actions.values():
                if a["incident"] == inc["id"]:
                    L.append(f"- {a['id']} `{a['action']}` on `{a['target']}` - risk {a['risk']}, status "
                             f"**{a['status']}**, by {a['actor'] or 'n/a'}; policy: {'; '.join(a['policy']['reasons'])}")
            L += ["", "## Timeline"]
            L += [f"- T+{fmt_s(e['t'])} `{e['kind']}` {e['text']}" for e in inc["timeline"]]
            return "\n".join(L) + "\n"
