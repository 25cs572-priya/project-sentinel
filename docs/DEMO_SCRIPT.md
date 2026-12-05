# Demo script (4–5 minutes)

**Setup:** open the deployed URL (or `python server.py`), paste the admin token, make sure mode = *Auto-heal*. Optional: set `ANTHROPIC_API_KEY` so the badge reads "AI: claude-… + rules cross-check".

1. **Baseline (20 s).** Six services green; the KPI strip shows 6/6 healthy. "Sentinel has learned each service's normal behaviour — no static thresholds."
2. **Predictive self-heal (60 s).** Chaos console → *Memory leak*. Within ~50 simulated seconds a *memory forecast* alert opens an incident
   **before the crash**. Show the RCA card: root cause, confidence, evidence chips (hover = the raw record).
   Sentinel restarts `orders` on its own (low risk), then the timeline shows **Recovery verified**. Open *Recovery report*.
3. **Cascading failure + human in the loop (90 s).** Click *Bad deployment*. `payments`, `orders`, `gateway` alert — **one** incident, root cause
   `payments`, evidence includes the deploy event and the NullPointerException logs. The rollback is high-risk, so Sentinel *asks*. Show the workflow steps, click **Approve & execute**; verification → resolved. Mention the audit tab.
4. **Verification & fallback (60 s).** Inject *Bad deployment* again, click **Reject**. Sentinel tries the alternative (restart), verification
   fails (a restart cannot fix a bad build) and it escalates to on-call with the full diagnosis. "It knows when it did *not* fix the problem."
5. **Other failure classes (45 s).** *Traffic spike* → scale out. *Cache outage* → restart cache. *DB connection exhaustion* → pool reset without restarting the db. Switch to **Observe** mode to show recommend-only.
6. **Evidence (30 s).** `python eval.py` (or show `docs/EVAL_RESULTS.md`): detection, RCA accuracy, groundedness, MTTR vs the 25-minute manual assumption, 0 false positives in 600 fault-free ticks; two overlapping faults both healed.
7. **Cloud (20 s).** Show Cloud Run service, `/healthz`, region, min/max instances, and where the key lives (Secret Manager).

**Privacy beat (use *Cache outage* or *DB connection exhaustion*, which involve `auth`):** point at the line "N sensitive value(s) redacted before analysis" and at the live-log panel: emails, IPs and tokens in auth's warning logs never reach the model.

**Reproducible CLI demo:** `python run_demo.py bad_deploy` prints the full incident report. `python -m unittest discover -s tests -v` runs the safeguard tests.
