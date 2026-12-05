"""Headless demo: python run_demo.py [memory_leak|bad_deploy|traffic_spike|cache_down|db_conn_exhaustion]"""
import sys
from sentinel.engine import Engine
from sentinel.llm import LLMClient
from sentinel.sim import VALID_TARGETS

kind = sys.argv[1] if len(sys.argv) > 1 else "bad_deploy"
svc = {"cache_down": "cache", "db_conn_exhaustion": "db"}.get(kind, "payments" if kind == "bad_deploy" else "orders")
e = Engine(seed=1, persist=False, rca_async=False, llm=LLMClient(api_key=""))
e.inject(kind, svc)
approved = set()
for _ in range(120):
    e.tick()
    for i in e.incidents.values():
        if i["status"] == "awaiting_approval" and i["id"] not in approved:
            print(f"  [tick {e.env.tick}] human approves {i['id']}")
            e.approve(i["id"]); approved.add(i["id"])
    if e.incidents and all(i["status"] in ("resolved", "escalated", "merged") for i in e.incidents.values()):
        break
for iid in e.incidents:
    if e.incidents[iid]["status"] != "merged":
        print(e.report(iid))
