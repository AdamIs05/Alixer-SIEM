# Performance measurements
<!-- this is made by Adam Iskandar @adamiiskandr -->
Measured with `scripts/benchmark.py 10000` (reproducible; drops/recreates tables in a **scratch** database).

**Environment:** 1 vCPU, ~4 GB RAM, Linux 6.18 sandbox; PostgreSQL 16.2 and the application on the *same* host (unix socket); single worker; one session. **Dataset:** 10,000 synthetic Linux auth events over 24 h (≈6 % failed logins plus 5 brute-force bursts that produce 10 alerts).

| Measurement | Result |
|---|---|
| Ingest + parse + normalize + store + detect (10,000 events, one job) | **3.42 s ≈ 2,900 events/s** (SQLite on same host: 1.82 s) |
| Dashboard summary, 24 h range | median **34 ms**, p95 47 ms (target < 2 s) |
| Event search, filtered / unfiltered (page of 50) | median 9 ms / 12 ms |
| Alert list | median 7 ms |
| Summary report (JSON) | median 12 ms |

Caveats: small dataset, no concurrency, DB co-located, warm cache. These are acceptance measurements under stated conditions, not capacity claims. Re-run on your hardware and larger N (e.g. `100000`) before sizing a deployment.
