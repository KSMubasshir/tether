"""E2 (RQ3): how long after a committed revocation do verifiers still admit effects?

Each trial runs the real UC2 workflow (``revocation-trial``): Poisson payments from a standing budget lease, a root
revocation at a random time with a renewal racing it half the time, and an adversarial holder that keeps stapling its
newest liveness evidence. The measured value is ground truth from the bank's transaction log: the last admitted
payment minus the authority's commit time. Skew is the bank verifier's clock offset; within-bound trials sample
|skew| <= delta = 1 s, beyond-bound trials sample 2-5 s behind. The final-window indicator records any admission in the last ten seconds.
"""
import argparse
import csv
import logging
import random
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from .configs import CONFIGS
from . import style

DELTA = 1.0
HORIZON = 45.0
SERIES = [  # (label, config, params, analytic bound or None)
    ('Tether Δv=1 s', 'Ours', {'dv': 1}, 1 + DELTA),
    ('Tether Δv=5 s', 'Ours', {'dv': 5}, 5 + DELTA),
    ('Tether Δv=30 s', 'Ours', {'dv': 30}, 30 + DELTA),
    ('B5 W=5 s', 'B5', {'dv': 5}, 5 + DELTA),            # the last root heartbeat is no newer than the commit
    ('B4 online', 'B4', {}, DELTA),
    ('B3 expiry', 'B3', {}, None),
    ('A-push 0% loss', 'A-push', {'loss': 0.0}, None),
    ('A-push 10% loss', 'A-push', {'loss': 0.1}, None),
    ('A-push 50% loss', 'A-push', {'loss': 0.5}, None),
    ('A-push 100% loss', 'A-push', {'loss': 1.0}, None),
]
BEYOND = [('Tether Δv=5 s, skew beyond δ', 'Ours', {'dv': 5}, 5 + DELTA)]


def trial(label, config_name, params, bound, seed, beyond):
    logging.disable(logging.CRITICAL)
    from ..scenarios import uc2
    rng = random.Random(seed)
    skew = -rng.uniform(2, 5) if beyond else rng.uniform(-DELTA, DELTA)
    p = dict(params, seed=seed, skew=skew, sticky=True, horizon=HORIZON)
    r = uc2.run_scenario('revocation-trial', config=None if config_name == 'Ours' else CONFIGS[config_name], params=p)
    t_commit = r['t_commit']
    admitted = sorted(t['t'] for t in r['transactions']['bank'])
    after = [t - t_commit for t in admitted if t >= t_commit]
    last = max(after) if after else 0.0
    censored = bool(after) and last >= HORIZON - 10.0  # still admitting far beyond every finite bound
    return {'series': label, 'config': config_name, 'dv': params.get('dv', ''), 'loss': params.get('loss', ''),
            'skew': round(skew, 3), 'beyond_delta': beyond, 'seed': seed, 'admitted_after_commit': len(after),
            'last_admission_after_commit': round(last, 3), 'censored': censored,
            'bound': bound if bound is not None else '',
            'violates_bound': bool(bound is not None and last > bound + 1e-9),
            'mechanism_path': {'Ours': 'liveness lease (InboundPEP + verify_live)', 'B5': 'heartbeats (verify_heartbeats)',
                               'B4': 'online /check per effect', 'B3': 'grant expiry only',
                               'A-push': 'pushed epoch cache'}[config_name]}


def run(output='results', *, trials=100, seed=3202, workers=None):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    jobs = [(l, c, p, b, seed + 1000 * i + k, False) for i, (l, c, p, b) in enumerate(SERIES) for k in range(trials)]
    jobs += [(l, c, p, b, seed + 99000 + k, True) for (l, c, p, b) in BEYOND for k in range(trials)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(trial, *zip(*jobs)))
    with (out / 'revocation.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    summary = summarize(rows)
    with (out / 'revocation_summary.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(summary[0]))
        writer.writeheader()
        writer.writerows(summary)
    plot(rows, out)
    return rows


def summarize(rows):
    result = []
    for label in [s[0] for s in SERIES + BEYOND]:
        sel = [r for r in rows if r['series'] == label]
        vals = np.array([r['last_admission_after_commit'] for r in sel])
        result.append({'series': label, 'n': len(sel), 'median_s': round(float(np.median(vals)), 2),
                       'p95_s': round(float(np.percentile(vals, 95)), 2), 'max_s': round(float(vals.max()), 2),
                       'censored': sum(r['censored'] for r in sel), 'violations': sum(r['violates_bound'] for r in sel),
                       'bound_s': sel[0]['bound']})
    return result


def plot(rows, out, *, write_ecdf=True):
    """Render the two revocation comparisons from measured payment timestamps."""
    from matplotlib import pyplot as plt

    grouped = defaultdict(list)
    for row in rows:
        grouped[row['series']].append(row)
    samples = {
        label: np.sort([float(row['last_admission_after_commit']) for row in trials])
        for label, trials in grouped.items()
    }
    clock_series = [
        ('Tether Δv=5 s', 'Skew within 1 s', '#126778', 'o', '-'),
        (BEYOND[0][0], '2–5 s slow', '#ae4e17', 's', (0, (2.8, 1.0))),
    ]
    deadline = float(grouped[clock_series[0][0]][0]['bound'])
    end_time = max(10, np.ceil(max(samples[label][-1] for label, *_ in clock_series)))

    style.setup()
    fig, (clock, push) = plt.subplots(1, 2, figsize=(style.WIDTH, 1.68),
                                      gridspec_kw={'width_ratios': [1.34, 1]})
    fig.subplots_adjust(left=0.138, right=0.987, bottom=0.295, top=0.785, wspace=0.24)
    for ax, title, subtitle in [(clock, '(a)  Tether, 5 s limit', 'Payment after time t'),
                                (push, '(b)  Push only', 'Payment in final 10 s')]:
        ax.set_title(title, loc='left', fontsize=7.7, fontweight='bold', pad=12)
        ax.text(0, 1.05, subtitle, transform=ax.transAxes, fontsize=6.7)
        ax.set_ylim(-3, 104)
        ax.set_yticks([0, 50, 100])
        ax.set_axisbelow(True)
        ax.grid(axis='y', color=style.GRID, linewidth=0.55)
        ax.tick_params(length=2, pad=1.7)
    clock.set_ylabel('Trials (%)', labelpad=2.0)
    clock.set_xlim(0, end_time)
    clock.set_xticks([0, 2, 4, deadline, 8, end_time])
    clock.set_xlabel('Time after commit, t (s)', labelpad=2.5)
    clock.axvline(deadline, color=style.INK2, linewidth=0.8, linestyle=':')
    clock.text(deadline, 103, 'bound', ha='center', va='top', color=style.INK2,
               fontsize=6.0, bbox={'facecolor': 'white', 'edgecolor': 'none', 'pad': 0.5})
    for label, legend, color, marker, linestyle in clock_series:
        times = samples[label]
        knots = np.unique(np.r_[0, times, end_time])
        # At each knot, show the fraction of trials with a strictly later admission.
        survival = 100 * (len(times) - np.searchsorted(times, knots, side='right')) / len(times)
        clock.step(knots, survival, where='post', color=color, linestyle=linestyle,
                   linewidth=1.25, label=legend)
        late = 100 * np.mean(times > deadline)
        clock.plot(deadline, late, marker=marker, markersize=3.5, color=color,
                   markeredgecolor='white', markeredgewidth=0.35, clip_on=False)
        high = late > 85
        clock.annotate(f'{late:.0f}%', (deadline, late), xytext=(3, -4 if high else 4),
                       va='top' if high else 'bottom', textcoords='offset points',
                       color=color, fontsize=6.5, fontweight='bold')
    clock.legend(loc='lower center', bbox_to_anchor=(0.50, 0.005), bbox_transform=fig.transFigure,
                 ncol=2, handlelength=1.6, handletextpad=0.45, columnspacing=1.15)

    losses, final_rates = [], []
    for label, config, params, _ in SERIES:
        if config == 'A-push':
            losses.append(params['loss'] * 100)
            # The experiment records this indicator before rounding displayed timestamps.
            trials = grouped[label]
            final_rates.append(100 * sum(str(r['censored']) == 'True' for r in trials) / len(trials))
    positions = np.arange(len(losses))
    push.set_xlim(-0.55, len(losses) - 0.43)
    push.tick_params(axis='y', left=False, labelleft=False)
    push.spines['left'].set_visible(False)
    push.set_xticks(positions, [f'{loss:g}%' for loss in losses])
    push.set_xlabel('Push loss setting', labelpad=2.5)
    for x, rate in zip(positions, final_rates):
        push.vlines(x, 0, rate, color='#626a70', linewidth=1)
        push.plot(x, rate, marker='D', markersize=3.3, color='#333a40', clip_on=False)
        # Place the upper endpoint's label inside the axes, away from the subtitle.
        below = rate > 88
        push.annotate(f'{rate:.0f}', (x, rate), xytext=(-2, -3) if below else (0, 4),
                      textcoords='offset points', ha='right' if below else 'center',
                      va='top' if below else 'bottom', color=style.INK, fontsize=6.5)
    fig.savefig(out / 'fig_revocation.pdf', bbox_inches=fig.bbox_inches,
                metadata={'CreationDate': None, 'ModDate': None})
    plt.close(fig)

    if write_ecdf:
        # Keep the archived ECDF table's eight series and row order for existing readers.
        ecdf_series = ('B3 expiry', 'A-push 50% loss', 'A-push 10% loss', 'B5 W=5 s',
                       'B4 online', 'Tether Δv=30 s', 'Tether Δv=5 s', 'Tether Δv=1 s')
        with (out / 'fig_revocation.csv').open('w', newline='') as f:
            writer = csv.writer(f)
            writer.writerow(['series', 'x_s', 'ecdf'])
            for label in ecdf_series:
                times = samples[label]
                writer.writerows((label, t, rank / len(times)) for rank, t in enumerate(times, 1))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--trials', type=int, default=100)
    parser.add_argument('--plot-from', type=Path, metavar='TRIAL_CSV',
                        help='regenerate the PDF from a saved revocation.csv')
    args = parser.parse_args()
    if args.plot_from:
        out = Path(args.output)
        out.mkdir(parents=True, exist_ok=True)
        with args.plot_from.open(newline='') as f:
            plot(csv.DictReader(f), out, write_ecdf=False)
    else:
        run(args.output, trials=args.trials)


if __name__ == '__main__':
    main()
