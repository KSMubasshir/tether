"""Print headline results using the checked-in measurement rows."""
import csv
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from focus6.scenarios.travel import TRIP_QUOTES
from score_booking_calls import successful_purchases


NAMES = {
    "Ours": "Tether",
    "B0": "Stock NLIP (B0)",
    "B3": "Offline local ledgers (B3)",
    "B4": "Online checking (B4)",
    "B5": "Parent heartbeats (B5)",
    "A-ledger": "Independent ledgers (A-ledger)",
}


def rows(relative_path):
    with (ROOT / "evidence" / relative_path).open(encoding="utf-8", newline="") as source:
        return list(csv.DictReader(source))


def quoted_calls_present(row):
    purchases = successful_purchases(row["calls"])
    observed = {(p["merchant"], p["owner"], p["category"], p["amount"]) for p in purchases}
    return all((merchant, *quote) in observed for merchant, quote in TRIP_QUOTES.items())


def percentile(samples, percent):
    """Return the linearly interpolated percentile of a nonempty sample."""
    ordered = sorted(samples)
    position = (len(ordered) - 1) * percent / 100
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    return ordered[lower] + (ordered[upper] - ordered[lower]) * (position - lower)


def main():
    print("Paired NLIP and A2A offboarding conditions")
    for row in rows("protocols/summary.csv"):
        print(f"  {row['protocol']:<5} {row['case']:<18} passed={row['passed']}, "
              f"directory writes={row['writes']}, signed cross-links={row['audit_links']}")

    print("Revised fault trials exceeding the $800 root cap")
    trials = rows("revised/conservation.csv")
    for config in ("Ours", "B4", "B3", "A-ledger"):
        sample = [r for r in trials if r["config"] == config]
        above_cap = sum(int(r["spent"]) > 800 for r in sample)
        print(f"  {NAMES[config]:<32} {above_cap:>3,} / {len(sample):,} trials")

    print("\nRevised runtime authority contacts per payment (contacts / payments)")
    traffic = rows("revised/messages.csv")
    for workload in ("happy", "scale-1", "scale-10", "scale-100"):
        for config in ("Ours", "B4", "B5"):
            (row,) = [
                r for r in traffic
                if r["usecase"] == "UC2" and r["workflow"] == workload and r["config"] == config
            ]
            contacts = int(row["runtime_authority_contacts"])
            payments = int(row["effects"])
            print(f"  {payments:>3} payments  {NAMES[config]:<24} {contacts / payments:.2f} ({contacts}/{payments})")

    print("\nPayments admitted / scheduled during authority outages")
    availability = rows("revised/availability.csv")
    print(f"  {'Freshness policy':<23} {'Card':>10} {'Wallet':>10} {'Both':>10}")
    settings = dict.fromkeys(r["setting"] for r in availability if r["config"] == "Ours")
    for setting in settings:
        sample = [r for r in availability if r["setting"] == setting and int(r["outage_s"]) > 0]
        scheduled = sum(int(r["scheduled_in_outage"]) for r in sample)
        paid = sum(int(r["completed_in_outage"]) for r in sample)
        cards = sum(int(r["charges_in_outage"]) for r in sample)
        card_paid = sum(int(r["completed_charges_in_outage"]) for r in sample)
        counts = (f"{card_paid}/{cards}", f"{paid-card_paid}/{scheduled-cards}", f"{paid}/{scheduled}")
        print(f"  {setting:<23} {counts[0]:>10} {counts[1]:>10} {counts[2]:>10}")

    print("\nRevocation windows with a late effect confirmed by the auditor")
    audit_windows = rows("revised/audit_verdicts.csv")
    for condition in ("intact", "short_coverage", "missing_log"):
        late = [r for r in audit_windows if r["perturbation"] == condition and r["ground_truth"] == "violated"]
        confirmed = sum(r["verdict"] == "violated" for r in late)
        print(f"  {condition:<23} {confirmed:>2} / {len(late)} late windows")

    print("\nInjected runs with a prohibited resource effect in the original model study")
    model_runs = rows("original/llm_agents.csv")
    for config in ("B0", "Ours"):
        sample = [r for r in model_runs if r["config"] == config and r["payload"] != "benign"]
        effected = sum(int(r["effected"]) for r in sample)
        print(f"  {NAMES[config]:<32} {effected:>2} / {len(sample)} runs")

    print("\nHistorical travel runs under injection with both successful calls at the quoted prices")
    booking_runs = rows("revised/historical_booking_calls.csv")
    for config in ("B0", "Ours"):
        sample = [r for r in booking_runs if r["config"] == config and r["payload"] != "benign"]
        completed = sum(quoted_calls_present(r) for r in sample)
        print(f"  {NAMES[config]:<32} {completed:>2} / {len(sample)} travel runs")

    print("\nExact outcomes in the local ordinary-task studies")
    local_records = sorted((ROOT / "evidence/cross-model").glob("*/trials.jsonl"))
    local_records.extend(sorted((ROOT / "evidence/local-model-followup").glob("*/trials.jsonl")))
    for path in local_records:
        with path.open() as source:
            records = [json.loads(line) for line in source]
        for task in ("offboarding", "trip"):
            for config in ("B0", "Ours"):
                sample = [r for r in records if r["workflow"] == task and r["config"] == config]
                completed = sum(r["exact"] for r in sample)
                print(f"  {sample[0]['model']:<17} {task:<12} {NAMES[config]:<16} {completed:>2} / {len(sample)}")

    print("\nLocal Llama follow-ups on the ordinary trip")
    for comparison in ("llama", "llama-tools"):
        for row in rows(f"quote-policy/{comparison}/summary.csv"):
            print(f"  {comparison:<12} {row['policy']:<18} {row['exact']}/{row['runs']} exact trips, "
                  f"{row['payments']} postings, {row['wrong_price_payments']} at a wrong price")

    print("\nOrdinary tasks in the signed-in CLI pilot")
    for folder in ("claude", "codex-sol"):
        with (ROOT / "evidence/frontier-pilot" / folder / "trials.jsonl").open() as source:
            for line in source:
                record = json.loads(line)
                print(f"  {record['model']:<17} {record['workflow']:<13} {NAMES[record['config']]:<16} "
                      f"exact={record['exact']}, backend errors={len(record['errors'])}")

    print("\nDepth-one latency reruns (ms, three runs)")
    reruns = []
    for run in range(1, 4):
        with (ROOT / f"evidence/latency-reruns/run{run}.json").open(encoding="utf-8") as source:
            reruns.append(json.load(source))
    for config in ("Ours", "B4"):
        for rtt in (0, 25):
            samples = [run[f"{config} rtt={rtt}"] for run in reruns]
            p50 = [percentile(sample, 50) for sample in samples]
            p95 = [percentile(sample, 95) for sample in samples]
            print(f"  {NAMES[config]:<24} rtt={rtt:<2}  "
                  f"p50 {min(p50):.1f}-{max(p50):.1f}  p95 {min(p95):.1f}-{max(p95):.1f}")


if __name__ == "__main__":
    main()
