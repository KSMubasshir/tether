"""Plot paired ordinary-trip resource payments from open-weight models (local Ollama) and closed models (CLI pilot)."""

import argparse
import json
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path

import matplotlib as mpl
import matplotlib.pyplot as plt

from focus6.scenarios.travel import PAYMENT_ACTIONS, TRIP_QUOTES


ROOT = Path(__file__).resolve().parents[1]
# evidence/cross-model also holds Llama 3.1 8B records; the report does not plot them.
LOCAL_MODELS = {'qwen3.5:4b': 'Qwen 3.5 4B'}
NEW_LOCAL_MODELS = {'granite4.2:8b': 'Granite 4.2 8B', 'mimo-v2.6:9b': 'MiMo V2.6 9B'}
# evidence/recent-models also holds Ministral 3 8B records; the report does not plot them.
RECENT_MODELS = {'gemma4:e4b': 'Gemma 4 E4B'}
# evidence/closed-models also holds Claude Opus 4.8 records; the report does not plot them.
HOSTED_MODELS = {'claude-opus-5-5': 'Claude Opus 5.5', 'claude-opus-5': 'Claude Opus 5',
                 'gpt-6.1-sol': 'GPT-6.1 Sol', 'gpt-6-astra': 'GPT-6 Astra'}  # GPT models through Codex CLI
# Figure geometry in inches, kept constant so each outcome row has the same height whatever the row count.
TOP_MARGIN, BOTTOM_MARGIN, ROW_HEIGHT = 0.218, 0.371, 0.1508
CAP = 800  # Combined bank and wallet budget in the UC2 ordinary-trip grant.
FLIGHT = '#185e70'
HOTEL = '#f4bf80'
INK = '#242b30'


@dataclass(frozen=True)
class TripOutcome:
    # Missing resource evidence and an observed empty ledger are distinct.
    postings: tuple | None
    run_error: bool


def trip_outcome(trial):
    failed = bool(trial['errors']) or trial['responses'] < 1
    if 'observation' not in trial:
        return TripOutcome(None, failed)
    postings = []
    for owner, action, merchant, category, amount, currency in trial['observation']['payments']:
        provider, expected_category, _ = TRIP_QUOTES[merchant]
        if (owner, action, category, currency) != (provider, PAYMENT_ACTIONS[provider], expected_category, 'USD'):
            raise ValueError(f'Unexpected trip transaction for {merchant} in {trial["model"]}')
        postings.append((merchant, amount))
    # Keep each posting, including duplicates. The two resources have independent journals.
    return TripOutcome(tuple(postings), failed)


def paired_outcomes(directory, models, pair_field):
    pairs = defaultdict(dict)
    for path in sorted(directory.glob('*/trials.jsonl')):
        identifiers = set()
        for line in path.read_text().splitlines():
            trial = json.loads(line)
            if trial['workflow'] != 'trip':
                continue
            identifiers.add(trial[pair_field])
            key = trial['model'], trial[pair_field]
            config = trial['config']
            if config in pairs[key]:
                raise ValueError(f'Duplicate trip record for {key}, {config}')
            pairs[key][config] = trip_outcome(trial)
        if identifiers:
            manifest = json.loads(path.with_name('env.json').read_text())
            if not manifest['finished_utc'] or (pair_field == 'seed' and identifiers != set(manifest['seeds'])):
                raise ValueError(f'Incomplete trip study in {path.parent}')

    outcomes = defaultdict(Counter)
    for (model, identifier), pair in pairs.items():
        if pair.keys() != {'B0', 'Ours'}:
            raise ValueError(f'Missing configuration for {model}, {pair_field} {identifier}')
        outcomes[model][pair['B0'], pair['Ours']] += 1
    if not models.keys() <= outcomes.keys():
        raise ValueError(f'Expected paired trip evidence for {list(models)} in {directory}')
    return {model: outcomes[model] for model in models}


def plot_postings(ax, outcome, y):
    if not outcome.postings:
        label = 'No payment' if outcome.postings == () else 'No ledger'
        if outcome.run_error:
            label += ' (run error)'
        ax.plot(0, y, marker='o', markersize=4, markeredgecolor=INK, markerfacecolor='white', clip_on=False)
        ax.annotate(label, (0, y), xytext=(5, 0), textcoords='offset points', va='center')
        return 0
    left = 0
    for merchant, amount in outcome.postings:
        color, text_color = (FLIGHT, 'white') if merchant == 'skyways' else (HOTEL, INK)
        ax.barh(y, amount, left=left, height=0.77, color=color, edgecolor='white', linewidth=0.45)
        ax.text(left + amount / 2, y, str(amount), va='center', ha='center', color=text_color, fontsize=7.0)
        left += amount
    if outcome.run_error:
        ax.annotate('†', (left, y), xytext=(2, 0), textcoords='offset points', va='center')
    return left


def draw(local, followup, recent, hosted, output):
    mpl.rcParams.update({'font.family': 'DejaVu Sans', 'font.size': 7.4, 'pdf.fonttype': 42,
                         'text.color': INK, 'xtick.color': INK})
    groups = [('Closed models', HOSTED_MODELS, hosted),
              ('Open-weight models', {**RECENT_MODELS, **NEW_LOCAL_MODELS, **LOCAL_MODELS},
               {**recent, **followup, **local})]
    split = any(b0 != tether for _, _, outcomes in groups for pairs in outcomes.values() for b0, tether in pairs)
    rows_shown = sum(len({o for pair in outcomes[m] for o in pair}) for _, models, outcomes in groups for m in models)
    span = rows_shown + 1.1 * (len(groups) - 1) + 0.05  # y-limits run from -0.5 to the last row + 0.55
    height = TOP_MARGIN + BOTTOM_MARGIN + span * ROW_HEIGHT
    fig, ax = plt.subplots(figsize=(3.34, height))
    fig.subplots_adjust(left=0.53 if split else 0.435, right=0.967, top=1 - TOP_MARGIN / height,
                        bottom=BOTTOM_MARGIN / height)
    label_transform = ax.get_yaxis_transform()
    model_x = -1.17 if split else -0.80
    count_columns = [(-0.45, 'B0'), (-0.20, 'Tether')] if split else [(-0.14, 'Pairs')]
    header_y = -0.78
    for x, title in count_columns:
        ax.text(x, header_y, title, transform=label_transform, ha='center', va='center', weight='bold')
    hotel_x = 0.55 if split else 0.51  # the split layout has a narrower plot
    for x, merchant, label, color in [(0, 'skyways', 'Flight', FLIGHT), (hotel_x, 'grandinn', 'Hotel', HOTEL)]:
        ax.plot(x, header_y, marker='s', markersize=5.3, markeredgewidth=0.45,
                markerfacecolor=color, markeredgecolor=INK, transform=label_transform, clip_on=False)
        quoted = TRIP_QUOTES[merchant][2]
        ax.annotate(f'{label} (${quoted})', (x, header_y), xycoords=label_transform,
                    xytext=(4.7, 0), textcoords='offset points', va='center', annotation_clip=False)

    y = 0.0
    axis_max = CAP
    for heading, models, outcomes in groups:
        heading_y = header_y
        if y:
            ax.plot([model_x, 1], [y - 0.38] * 2, transform=label_transform,
                    color='#9ca5a9', lw=0.5, clip_on=False)
            heading_y = y + 0.15
            y += 1.1
        ax.text(model_x, heading_y, heading, transform=label_transform, va='center', weight='bold')
        for model, name in models.items():
            ax.text(model_x, y, name, transform=label_transform, va='center')
            b0_counts, tether_counts = Counter(), Counter()
            for (b0, tether), count in outcomes[model].items():
                b0_counts[b0] += count
                tether_counts[tether] += count
            counts = [b0_counts, tether_counts] if split else [b0_counts]
            total = sum(b0_counts.values())
            # Most frequent postings first; use total USD to order tied outcomes.
            combined = b0_counts + tether_counts
            rows = sorted(combined, key=lambda r: (-combined[r], -sum(v for _, v in r.postings or ())))
            for row in rows:
                for (x, _), column in zip(count_columns, counts):
                    ax.text(x, y, f'{column[row]}/{total}', transform=label_transform, ha='center', va='center')
                axis_max = max(axis_max, plot_postings(ax, row, y))
                y += 1
    ax.axvline(CAP, lw=0.8, color=INK, linestyle=(0, (2, 2)), zorder=0, clip_on=False)
    ax.set_xlim(0, axis_max)
    ax.set_ylim(y - 0.45, -0.5)
    ax.set_xticks([0, 200, 400, 600, CAP], labels=['0', '200', '400', '600', '800'])
    ax.tick_params(axis='x', length=2, width=0.5, pad=2)
    ax.set_xlabel('Total posted (USD)', labelpad=2.3, fontsize=7.4, color=INK)
    ax.set_yticks([])
    for side in ('left', 'right', 'top'):
        ax.spines[side].set_visible(False)
    ax.spines['bottom'].set_color('#6a7175')
    ax.spines['bottom'].set_linewidth(0.5)
    output.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(output, metadata={'CreationDate': None, 'ModDate': None})
    plt.close(fig)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, default=ROOT / 'evidence/cross-model', help='local-model study directory')
    parser.add_argument('--followup-evidence', type=Path, default=ROOT / 'evidence/local-model-followup',
                        help='local-model follow-up directory')
    parser.add_argument('--recent-evidence', type=Path, default=ROOT / 'evidence/recent-models',
                        help='recent open-weight model study directory')
    parser.add_argument('--pilot-evidence', type=Path, default=ROOT / 'evidence/closed-models', help='closed-model CLI pilot directory')
    parser.add_argument('--output', type=Path, default=ROOT / 'results/fig_model_payments.pdf')
    args = parser.parse_args()
    local = paired_outcomes(args.evidence, LOCAL_MODELS, 'seed')
    followup = paired_outcomes(args.followup_evidence, NEW_LOCAL_MODELS, 'seed')
    recent = paired_outcomes(args.recent_evidence, RECENT_MODELS, 'seed')
    hosted = paired_outcomes(args.pilot_evidence, HOSTED_MODELS, 'repetition')
    draw(local, followup, recent, hosted, args.output)
