# Depth-one latency reruns

The [archived latency measurements](../revised/latency.csv) retain percentiles but not individual samples. These three reruns keep the 200 per-effect latencies for each depth-one setting in execution order: [run 1](run1.json), [run 2](run2.json), and [run 3](run3.json). The [summary](summary.csv) reports percentiles and counts from those samples. The historical `rtt` field is the assumed one-way delay per HTTP hop; nonzero-delay values add modeled network time to measured local time.

All three runs used commit `fc791d5` on 2026-11-26, on the same 12th Gen Intel Core i7-12700H machine as the archived run. They used Linux 7.0.0-43, Python 3.12.3, disk-backed temporary SQLite databases on ext4 (`/tmp`), one process, and one worker. From the repository root, reproduce a run with

```sh
.venv/bin/python scripts/latency_trace.py --output-dir results/latency-trace
```

The table shows p50 / p95 in milliseconds.

| Setting | Run 1 | Run 2 | Run 3 |
| --- | ---: | ---: | ---: |
| Ours, rtt 0 | 46.3 / 52.9 | 45.8 / 50.3 | 46.7 / 53.5 |
| Ours, rtt 25 | 96.2 / 103.1 | 96.2 / 103.7 | 96.6 / 101.5 |
| B4, rtt 0 | 82.0 / 95.6 | 80.6 / 96.0 | 85.8 / 94.9 |
| B4, rtt 25 | 234.6 / 246.2 | 234.1 / 246.0 | 234.8 / 246.5 |

Tether's local p95 was 50–54 ms in the reruns versus 244.6 ms in the archive; B4's was 95–96 ms versus 100.1 ms. Local medians matched the archive within a few milliseconds. Isolated samples above 1 second occurred in both Tether and B4 settings. Sporadic storage stalls are the most likely cause of the archived tail, but the archive cannot confirm this.
