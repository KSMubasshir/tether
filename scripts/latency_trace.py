"""Rerun the depth-one message benchmark and keep every sample in order."""

import argparse
import asyncio
import json
import logging
import tempfile
from pathlib import Path

import numpy as np
from focus6.eval import latency


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--tmp", type=Path, default=None, help="parent directory for temporary databases")
    args = parser.parse_args()

    logging.disable(logging.CRITICAL)
    captured = []
    original_percentiles = latency.percentiles

    def keep(values):
        captured.append(list(values))
        return original_percentiles(values)

    latency.percentiles = keep
    with tempfile.TemporaryDirectory(dir=args.tmp) as tmp:
        rows, *_ = asyncio.run(latency._measure(1, 200, Path(tmp)))

    messages = [row for row in rows if row["kind"] == "message"]
    samples = {}
    for row, values in zip(messages, captured):
        key = f"{row['config']} rtt={row['rtt_ms']}"
        v = np.array(values)
        slow = [i for i, value in enumerate(values) if value > 100]
        samples[key] = values
        print(f"{key:14s} p50={np.percentile(v, 50):7.1f} p95={np.percentile(v, 95):7.1f} "
              f"p99={np.percentile(v, 99):7.1f} max={v.max():7.1f} n>100ms={len(slow)} "
              f"first10={[round(value) for value in values[:10]]}")

    args.output_dir.mkdir(parents=True, exist_ok=True)
    with (args.output_dir / "samples.json").open("w", encoding="utf-8") as output:
        json.dump(samples, output)


if __name__ == "__main__":
    main()
