"""E3 (RQ4): task completion while the root's authority service is unreachable.

Each trial runs the real UC2 workflow (``availability-trial``): an 8-payment task (one every 15 s, alternating bank
card charges and wallet payments) from standing budget leases reserved before the outage; the authority is
unreachable for a given time starting at a random task phase. Completion during the outage = admitted / scheduled
payments inside the outage window (ground truth: the resources' transaction logs). The trade-off figure plots it
against each configuration's revocation bound, measured in E2 where available (``revocation_summary.csv``).
"""
import argparse
import csv
import logging
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import numpy as np

from .configs import CONFIGS
from . import style

OUTAGES = [0, 30, 60, 120, 300]
TIERS = {'payment.charge': 5, 'payment.pay': 300}
SETTINGS = [  # (label, config, params, revocation-summary series or analytic bound)
    ('Tether Δv=5 s', 'Ours', {'dv': 5}, 'Tether Δv=5 s'),
    ('Tether Δv=30 s', 'Ours', {'dv': 30}, 'Tether Δv=30 s'),
    ('Tether Δv=300 s', 'Ours', {'dv': 300}, 301.0),
    ('Tether tiers 5/300 s', 'Ours', {'tiers': TIERS}, 'Tether Δv=5 s'),
    ('B5 W=5 s', 'B5', {'dv': 5}, 'B5 W=5 s'),
    ('B4 online', 'B4', {}, 'B4 online'),
    ('B3 expiry', 'B3', {}, 172800.0),
]


def trial(label, config_name, params, outage, seed):
    logging.disable(logging.CRITICAL)
    from ..scenarios import uc2
    r = uc2.run_scenario('availability-trial', config=None if config_name == 'Ours' else CONFIGS[config_name],
                         params=dict(params, seed=seed, outage=outage))
    start, stop = r['outage']
    t0 = 1001.0
    scheduled = [t0 + 15 * i for i in range(8)]
    admitted = {round(t['t'], 6) for rows in r['transactions'].values() for t in rows}
    inside = [t for t in scheduled if start <= t < stop]
    done_inside = [t for t in inside if round(t, 6) in admitted]
    charges_inside = [t for i, t in enumerate(scheduled) if i % 2 == 0 and start <= t < stop]
    return {'setting': label, 'config': config_name, 'outage_s': outage, 'seed': seed,
            'scheduled_in_outage': len(inside), 'completed_in_outage': len(done_inside),
            'charges_in_outage': len(charges_inside),
            'completed_charges_in_outage': len([t for t in charges_inside if round(t, 6) in admitted]),
            'task_completed': len(admitted) == 8, 'payments_completed': len(admitted)}


def run(output='results', *, trials=40, seed=3303, workers=None, revocation_summary=None):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    jobs = [(l, c, p, o, seed + 7919 * i + k) for i, (l, c, p, _) in enumerate(SETTINGS) for o in OUTAGES for k in range(trials)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(trial, *zip(*jobs)))
    with (out / 'availability.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    plot(rows, out, Path(revocation_summary) if revocation_summary else out / 'revocation_summary.csv')
    return rows


def completion(rows, label):
    sel = [r for r in rows if r['setting'] == label and r['outage_s'] > 0 and r['scheduled_in_outage'] > 0]
    return sum(r['completed_in_outage'] for r in sel) / max(1, sum(r['scheduled_in_outage'] for r in sel))


def plot(rows, out, summary_path):
    measured = {}
    if summary_path.exists():
        with summary_path.open() as f:
            measured = {r['series']: float(r['max_s']) for r in csv.DictReader(f)}
    points = []
    for label, config, _, bound in SETTINGS:
        if isinstance(bound, str):
            x, source = measured.get(bound, np.nan), 'measured (E2 max)'
        else:
            x, source = bound, 'analytic'
        points.append({'setting': label, 'config': config, 'revocation_bound_s': x, 'bound_source': source,
                       'completion_during_outage': round(completion(rows, label), 3)})
    with (out / 'fig_tradeoff.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(points[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(points)
    fig, ax = style.figure(height=1.75)
    hue = {'Ours': style.COLORS['Ours'], 'B4': style.COLORS['B4'], 'B3': style.COLORS['B3']}
    offsets = {'Tether Δv=5 s': (-3, -11), 'Tether Δv=30 s': (5, 3), 'Tether Δv=300 s': (-6, -10),
               'Tether tiers 5/300 s': (6, 2), 'B5 W=5 s': (4, -11), 'B4 online': (3, 5), 'B3 expiry': (-6, -10)}
    for p in sorted(points, key=lambda q: q['config'] in hue):  # gray first, coloured points on top
        color = hue.get(p['config'], style.GRAY)
        # A log axis cannot display zero. Use the floor only for marker placement.
        plot_x = max(p['revocation_bound_s'], 0.1)
        ax.plot(plot_x, p['completion_during_outage'], linestyle='none',
                marker=style.MARKERS[p['config']], color=color, markersize=5 if p['config'] in hue else 7,
                markeredgecolor='white', markeredgewidth=0.5)
        dx, dy = offsets.get(p['setting'], (6, 2))
        text = p['setting'].replace('Tether ', '').replace('B4 online', 'B4')
        if p['revocation_bound_s'] == 0:
            text += ' (0 s)'
        ax.annotate(text, (plot_x, p['completion_during_outage']),
                    textcoords='offset points', xytext=(dx, dy), fontsize=6, color=style.INK,
                    ha='right' if dx < 0 else 'left')
    ax.set_xscale('log')
    ax.set_xlim(0.05, 1e6)
    ax.set_ylim(-0.17, 1.1)
    ax.set_xlabel('Revocation bound (s, log scale)')
    ax.set_ylabel('Completion during outage')
    from matplotlib.lines import Line2D
    handles = [Line2D([], [], linestyle='none', marker=style.MARKERS[c], color=hue.get(c, style.GRAY), label=style.name(c))
               for c in ('Ours', 'B4', 'B3', 'B5')]
    ax.legend(handles=handles, loc='lower right', ncol=2, handletextpad=0.3, columnspacing=0.8)
    style.save(fig, out / 'fig_tradeoff.pdf')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--trials', type=int, default=40)
    args = parser.parse_args()
    run(args.output, trials=args.trials)


if __name__ == '__main__':
    main()
