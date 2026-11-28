"""Plot payment traffic and stranded capacity from the archived UC2 evaluations."""
import argparse
import csv
from collections import defaultdict
from pathlib import Path
from statistics import mean

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch


ROOT = Path(__file__).resolve().parents[1]
PAYMENTS = (1, 10, 100)
LEASE_FLOORS = (50, 100, 200, 400)
STYLES = {
    "Ours": dict(label="Tether", facecolor="#17656b", edgecolor="#124d53"),
    "B4": dict(label="Online (B4)", facecolor="#fff5e7", edgecolor="#934715", hatch="///"),
}


def load_measurements(evidence):
    with (evidence / "messages.csv").open(newline="", encoding="utf-8") as source:
        traffic = [r for r in csv.DictReader(source) if r["usecase"] == "UC2"]
    contacts = {}
    for config in STYLES:
        contacts[config] = []
        for payments in PAYMENTS:
            row, = (r for r in traffic if r["config"] == config and r["workflow"] == f"scale-{payments}")
            if int(row["effects"]) != payments:
                raise ValueError(f"Unexpected payment count in {config}/scale-{payments}")
            contacts[config].append(int(row["runtime_authority_contacts"]) / payments)

    stranded = defaultdict(list)
    with (evidence / "conservation.csv").open(newline="", encoding="utf-8") as source:
        for row in csv.DictReader(source):
            if row["config"] in STYLES:
                key = (row["config"], int(row["lease_size"]))
                stranded[key].append(int(row["stranded_amount_seconds"]))
    recovery = {
        config: [mean(stranded[config, size]) for size in LEASE_FLOORS] for config in STYLES
    }
    return contacts, recovery


def grouped_bars(ax, data, categories):
    bars = {}
    for config, shift in (("Ours", -0.18), ("B4", 0.18)):
        positions = [i + shift for i in range(len(categories))]
        bars[config] = ax.bar(positions, data[config], width=0.32, linewidth=0.6, **STYLES[config])
    ax.set_xticks(range(len(categories)), labels=categories)
    ax.set_xlim(-0.55, len(categories) - 0.45)
    ax.grid(axis="y", color="#d7dadd", linewidth=0.5)
    ax.set_axisbelow(True)
    ax.tick_params(length=0, pad=2)
    return bars


def render(evidence, output):
    contacts, recovery = load_measurements(evidence)
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 7,
        "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False,
        "axes.spines.left": False, "axes.edgecolor": "#888888", "axes.linewidth": 0.5,
        "hatch.linewidth": 0.5,
    })
    fig, (traffic, faults) = plt.subplots(1, 2, figsize=(3.33, 1.54))
    fig.subplots_adjust(left=0.046, bottom=0.32, right=0.99, top=0.77, wspace=0.40)

    for ax, title, units in (
        (traffic, "(a) Repeated payments", "Runtime contacts / payment"),
        (faults, "(b) Fault recovery", "Stranded USD·s / trial"),
    ):
        ax.text(0, 1.43, title, transform=ax.transAxes, fontsize=7.5, fontweight="bold", va="top")
        ax.text(0, 1.18, units, transform=ax.transAxes, va="top")

    bars = grouped_bars(traffic, contacts, PAYMENTS)
    traffic.set_ylim(0, max(3.55, max(max(v) for v in contacts.values()) * 1.16))
    traffic.set_yticks([0, 1, 2, 3])
    traffic.set_xlabel("Payments in one run", labelpad=2.5)
    traffic.bar_label(bars["Ours"], labels=[f"{v:g}" for v in contacts["Ours"]], fontsize=6.5, padding=1.3)

    bars = grouped_bars(faults, recovery, LEASE_FLOORS)
    faults.set_ylim(0, max(max(v) for v in recovery.values()) * 1.21)
    faults.set_yticks([0, 100, 200])
    faults.set_xlabel("Tether lease floor (USD)", labelpad=2.5)
    for config, offset in (("Ours", 0), ("B4", 2)):
        last = bars[config][-1]
        top = last.get_height()
        faults.annotate(f"{top:.1f}", (last.get_x() + last.get_width() / 2, top),
                        xytext=(offset, 2), textcoords="offset points", ha="center", fontsize=6.5)

    fig.legend(handles=[Patch(**style) for style in STYLES.values()], loc="lower center",
               ncol=2, frameon=False, bbox_to_anchor=(0.5, -0.005), handlelength=1.4,
               handletextpad=0.5, columnspacing=1.8, borderaxespad=0)
    output.mkdir(parents=True, exist_ok=True)
    fig.savefig(output / "fig_payments.pdf", metadata={
        "Title": "Payment authority traffic and stranded funds during recovery",
        "Subject": "Archived UC2 one-bank scale runs and separate conservation fault trials",
        "CreationDate": None,
    })
    plt.close(fig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=ROOT / "evidence" / "revised")
    parser.add_argument("--output", type=Path, default=ROOT / "results", help="Figure output directory")
    args = parser.parse_args()
    render(args.evidence, args.output)
