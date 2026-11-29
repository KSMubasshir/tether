"""Plot runtime authority contacts for 100 bank payments against the standing-lease size (evidence/lease-size)."""
import argparse
import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


ROOT = Path(__file__).resolve().parents[1]
PAYMENTS = 100
PAYMENT_USD = 5
# Workflow name -> standing-lease size in USD. "scale-100" reserves the whole run at once.
WORKFLOWS = {"scale-100-r10": 10, "scale-100-r20": 20, "scale-100-r50": 50, "scale-100-r100": 100,
             "scale-100": PAYMENTS * PAYMENT_USD}
INK, MUTED, GRID = "#2b2b2b", "#6a7175", "#d7dadd"
STYLES = {
    "Ours": dict(label="Tether", color="#17656b", linestyle="-", marker="o", markerfacecolor="#17656b"),
    "B4": dict(label="Online (B4)", color="#934715", linestyle=(0, (3, 2)), marker="s", markerfacecolor="white"),
}


def load(evidence):
    with (evidence / "messages.csv").open(newline="", encoding="utf-8") as source:
        rows = [r for r in csv.DictReader(source) if r["workflow"] in WORKFLOWS]
    sizes = sorted(WORKFLOWS.values())
    contacts, status = {}, {}
    for config in STYLES:
        by_size = {}
        for row in rows:
            if row["config"] != config:
                continue
            if int(row["effects"]) != PAYMENTS:
                raise ValueError(f"Unexpected payment count in {config}/{row['workflow']}")
            by_size[WORKFLOWS[row["workflow"]]] = row
        if set(by_size) != set(sizes):
            raise ValueError(f"Missing lease sizes for {config}: {sorted(set(sizes) - set(by_size))}")
        contacts[config] = [int(by_size[s]["runtime_authority_contacts"]) for s in sizes]
        status[config] = {int(by_size[s]["authority_liveness"]) for s in sizes}
    return sizes, contacts, status


def render(evidence, output):
    sizes, contacts, status = load(evidence)
    plt.rcParams.update({
        "font.family": "DejaVu Sans", "font.size": 7, "text.color": INK,
        "pdf.fonttype": 42, "axes.spines.top": False, "axes.spines.right": False,
        "axes.spines.left": False, "axes.edgecolor": "#888888", "axes.linewidth": 0.5,
        "xtick.color": INK, "ytick.color": INK,
    })
    fig, ax = plt.subplots(figsize=(3.33, 1.5))
    fig.subplots_adjust(left=0.085, bottom=0.215, right=0.975, top=0.80)

    for config, style in STYLES.items():
        ax.plot(sizes, contacts[config], linewidth=1.4, markersize=3.6, markeredgewidth=0.9,
                markeredgecolor=style["color"], clip_on=False, zorder=3,
                **{k: v for k, v in style.items() if k != "label"})

    # Tether's status contacts do not depend on the lease size; the rest are one reserve and one settle per lease.
    tether_status, = status["Ours"]
    ax.axhline(tether_status, color=MUTED, linewidth=0.6, zorder=2)
    ax.text(sizes[0], tether_status - 6, f"Tether status contacts ({tether_status})", ha="left", va="top",
            fontsize=6.3, color=MUTED)

    for size, value in zip(sizes, contacts["Ours"]):
        ax.annotate(f"{value}", (size, value), xytext=(0, 4.5), textcoords="offset points",
                    ha="center", va="bottom", fontsize=6.5)

    ax.set_xscale("log")
    ax.set_xticks(sizes, labels=[f"${s}" for s in sizes])
    ax.minorticks_off()
    ax.set_xlim(sizes[0] / 1.25, sizes[-1] * 1.25)
    ax.set_ylim(0, 225)
    ax.set_yticks([0, 50, 100, 150, 200])
    ax.grid(axis="y", color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    ax.tick_params(length=0, pad=2.5)
    ax.set_xlabel(f"Standing-lease size for {PAYMENTS} ${PAYMENT_USD} payments", labelpad=2.5)
    ax.text(-0.085, 1.2, "Runtime authority contacts", transform=ax.transAxes, va="top")

    handles = [Line2D([], [], linewidth=1.4, markersize=3.6, markeredgewidth=0.9, markeredgecolor=s["color"],
                      **s) for s in STYLES.values()]
    fig.legend(handles=handles, loc="upper right", ncol=2, frameon=False, bbox_to_anchor=(0.985, 1.0),
               handlelength=2.4, handletextpad=0.5, columnspacing=1.8, borderaxespad=0.2)
    output.mkdir(parents=True, exist_ok=True)
    fig.savefig(output / "fig_payments.pdf", metadata={
        "Title": "Runtime authority contacts by standing-lease size",
        "Subject": "100 one-bank $5 payments with $10-$500 standing leases (evidence/lease-size)",
        "CreationDate": None,
    })
    plt.close(fig)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path, default=ROOT / "evidence" / "lease-size",
                        help="Directory with the lease-size messages.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "results", help="Figure output directory")
    args = parser.parse_args()
    render(args.evidence, args.output)
