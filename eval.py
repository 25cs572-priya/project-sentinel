"""Evaluation harness: measures detection, RCA accuracy, groundedness, recovery success, MTTR and false positives.

    python eval.py            # rule-based analyser, 10 seeds per scenario
    python eval.py --llm      # also evaluate Claude (needs ANTHROPIC_API_KEY)
    python eval.py --seeds 20

Ground truth comes from the simulator's hidden fault log, which Sentinel never sees.
The manual-ops baseline (25 min = 5 detect + 5 acknowledge + 10 diagnose + 5 fix) is a *modelled assumption*.
"""
import argparse
import json
import statistics as st

from sentinel.engine import Engine
from sentinel.llm import LLMClient

SCENARIOS = [("memory_leak", "orders"), ("bad_deploy", "payments"), ("traffic_spike", "orders"),
             ("cache_down", "cache"), ("db_conn_exhaustion", "db")]
EXPECT_CAUSE = {"memory_leak": {"memory_leak", "memory_exhaustion"}, "bad_deploy": {"bad_deployment"},
                "traffic_spike": {"capacity_saturation"}, "cache_down": {"service_down"},
                "db_conn_exhaustion": {"db_connection_exhaustion"}}
EXPECT_FIX = {"memory_leak": "restart_service", "bad_deploy": "rollback_deployment", "traffic_spike": "scale_out",
              "cache_down": "restart_service", "db_conn_exhaustion": "reset_connection_pool"}
APPROVAL_DELAY_TICKS = 6          # a human takes ~60 simulated seconds to approve a high-risk action


def run(ftype, svc, seed, llm):
    e = Engine(seed=seed, persist=False, rca_async=False, llm=llm)
    t0 = e.env.tick
    e.inject(ftype, svc)
    waiting = {}
    for _ in range(150):
        e.tick()
        for i in e.incidents.values():
            if i["status"] == "awaiting_approval":
                waiting.setdefault(i["id"], e.env.tick)
                if e.env.tick - waiting[i["id"]] >= APPROVAL_DELAY_TICKS:
                    e.approve(i["id"])
        live = [i for i in e.incidents.values() if i["status"] not in ("resolved", "escalated", "merged")]
        if e.incidents and not live:
            break
    incs = [i for i in e.incidents.values() if i["status"] != "merged"]
    first = min(incs, key=lambda i: i["opened_tick"]) if incs else None
    r = {"detected": bool(first), "incidents": len(incs)}
    if first:
        rca = first["rca"] or {}
        acts = [a for a in e.actions.values() if a["status"] in ("succeeded", "failed", "executed", "undone")]
        r.update(
            mttd_s=(first["opened_tick"] - t0) * e.spt,
            rca_ok=bool(rca) and rca["root_cause_service"] == svc and rca["cause_type"] in EXPECT_CAUSE[ftype],
            root_ok=bool(rca) and rca["root_cause_service"] == svc,
            grounded=rca.get("groundedness", 0.0), conf=rca.get("confidence", 0.0),
            first_action_ok=bool(acts) and acts[0]["action"] == EXPECT_FIX[ftype],
            recovered=first["status"] == "resolved" and not e.det.active,
            mttr_s=(first["resolved_tick"] - t0) * e.spt if first["resolved_tick"] else None,
            source=rca.get("source"))
    return r


def concurrent(seeds):
    """Two independent faults at once (cache outage + bad payments deploy): both must be healed."""
    ok = 0
    for seed in range(seeds):
        e = Engine(seed=seed, persist=False, rca_async=False, llm=LLMClient(api_key=""))
        e.inject("cache_down", "cache")
        e.inject("bad_deploy", "payments")
        for _ in range(200):
            e.tick()
            for i in e.incidents.values():
                if i["status"] == "awaiting_approval":
                    e.approve(i["id"])
        done = {(a["action"], a["target"]) for a in e.actions.values() if a["status"] == "succeeded"}
        ok += done == {("restart_service", "cache"), ("rollback_deployment", "payments")} and not e.det.active
    return ok, seeds


def false_positives(ticks=600):
    e = Engine(seed=99, persist=False, rca_async=False, llm=LLMClient(api_key=""))
    for _ in range(ticks):
        e.tick()
    return len(e.incidents), ticks


def summarize(name, rows):
    ok = [r for r in rows if r["detected"]]
    mttr = [r["mttr_s"] for r in ok if r.get("mttr_s")]
    pct = lambda k: 100 * sum(1 for r in ok if r.get(k)) / len(rows)
    return {"scenario": name, "runs": len(rows), "detected_%": round(100 * len(ok) / len(rows)),
            "rca_correct_%": round(pct("rca_ok")), "first_action_correct_%": round(pct("first_action_ok")),
            "recovered_%": round(pct("recovered")),
            "single_incident_%": round(100 * sum(1 for r in rows if r["incidents"] == 1) / len(rows)),
            "groundedness": round(st.mean(r["grounded"] for r in ok), 2) if ok else 0,
            "median_mttd_s": st.median(r["mttd_s"] for r in ok) if ok else None,
            "median_mttr_s": st.median(mttr) if mttr else None}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, default=10)
    ap.add_argument("--llm", action="store_true")
    ap.add_argument("--manual-baseline", type=int, default=1500)
    a = ap.parse_args()
    modes = [("rule-based analyser", LLMClient(api_key=""))]
    if a.llm:
        modes.append(("Claude + rule-based cross-check", LLMClient()))
    out, md = {}, ["# Evaluation results", "",
                   f"{a.seeds} seeded runs per scenario, random noise per seed. Ground truth = hidden injected fault. "
                   f"Manual baseline = {a.manual_baseline}s (assumption: 5 min detect + 5 ack + 10 diagnose + 5 fix).", ""]
    for label, llm in modes:
        rows_all, table = [], []
        for ftype, svc in SCENARIOS:
            rows = [run(ftype, svc, s, llm) for s in range(a.seeds)]
            rows_all += rows
            table.append(summarize(f"{ftype} @ {svc}", rows))
        out[label] = table
        fp, n = false_positives()
        overall = [r for r in rows_all if r.get("mttr_s")]
        med = st.median(r["mttr_s"] for r in overall)
        md += [f"## {label}", "", "| scenario | detected | RCA correct | 1st action correct | recovered | 1 incident | "
               "grounded | MTTD (s) | MTTR (s) |", "|---|---|---|---|---|---|---|---|---|"]
        for t in table:
            md.append(f"| {t['scenario']} | {t['detected_%']}% | {t['rca_correct_%']}% | {t['first_action_correct_%']}% | "
                      f"{t['recovered_%']}% | {t['single_incident_%']}% | {t['groundedness']} | "
                      f"{t['median_mttd_s']} | {t['median_mttr_s']} |")
        md += ["", f"- Overall median MTTR **{med:.0f}s** vs manual baseline **{a.manual_baseline}s** "
                   f"-> **{100 * (1 - med / a.manual_baseline):.0f}% faster** (includes a {APPROVAL_DELAY_TICKS * 10}s "
                   "human-approval delay on high-risk rollbacks).",
               f"- False-positive incidents on {n} fault-free ticks: **{fp}**",
               "- Two overlapping independent faults (cache outage + bad deploy): both healed in "
               "**%d/%d** runs" % concurrent(a.seeds), ""]
    print("\n".join(md))
    with open("docs/EVAL_RESULTS.md", "w") as f:
        f.write("\n".join(md))
    with open("docs/eval_results.json", "w") as f:
        json.dump(out, f, indent=2)


if __name__ == "__main__":
    main()
