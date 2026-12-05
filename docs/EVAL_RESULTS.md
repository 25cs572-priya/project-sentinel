# Evaluation results

3 seeded runs per scenario, random noise per seed. Ground truth = hidden injected fault. Manual baseline = 1500s (assumption: 5 min detect + 5 ack + 10 diagnose + 5 fix).

## rule-based analyser

| scenario | detected | RCA correct | 1st action correct | recovered | 1 incident | grounded | MTTD (s) | MTTR (s) |
|---|---|---|---|---|---|---|---|---|
| memory_leak @ orders | 100% | 100% | 100% | 100% | 100% | 1.0 | 50 | 130 |
| bad_deploy @ payments | 100% | 100% | 100% | 100% | 100% | 1.0 | 30 | 170 |
| traffic_spike @ orders | 100% | 100% | 100% | 100% | 100% | 1.0 | 30 | 110 |
| cache_down @ cache | 100% | 100% | 100% | 100% | 100% | 1.0 | 20 | 120 |
| db_conn_exhaustion @ db | 100% | 100% | 100% | 100% | 100% | 1.0 | 30 | 110 |

- Overall median MTTR **120s** vs manual baseline **1500s** -> **92% faster** (includes a 60s human-approval delay on high-risk rollbacks).
- False-positive incidents on 600 fault-free ticks: **0**
- Two overlapping independent faults (cache outage + bad deploy): both healed in **3/3** runs
