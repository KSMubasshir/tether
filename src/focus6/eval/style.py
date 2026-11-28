"""Shared print style for paper figures (one ACM column, 7 pt text, one y-axis, fixed colour per configuration)."""
import matplotlib

matplotlib.use('Agg')
import matplotlib.pyplot as plt  # noqa: E402

# Validated categorical palette; colour follows the configuration everywhere, never its rank.
COLORS = {'Ours': '#2a78d6', 'B4': '#eb6834', 'B3': '#1baf7a', 'B5': '#eda100', 'A-push': '#e87ba4',
          'A-ledger': '#008300', 'B2': '#6250d6', 'B1': '#e34948', 'B0': '#8a8984'}
MARKERS = {'Ours': 'o', 'B4': 's', 'B3': '^', 'B5': 'D', 'A-push': 'v', 'A-ledger': 'P', 'B2': 'X', 'B1': '*', 'B0': 'h'}
LINESTYLES = ['-', '--', ':', '-.']
GRAY, INK, INK2, GRID = '#8a8984', '#0b0b0b', '#52514e', '#e6e6e3'
LABEL = {'Ours': 'Tether'}
WIDTH, HEIGHT = 3.33, 2.1


def setup():
    plt.rcParams.update({
        'font.size': 7, 'axes.labelsize': 7, 'xtick.labelsize': 6.5, 'ytick.labelsize': 6.5, 'legend.fontsize': 6.5,
        'font.family': 'sans-serif', 'text.color': INK, 'axes.labelcolor': INK, 'xtick.color': INK2,
        'ytick.color': INK2, 'axes.edgecolor': INK2, 'axes.linewidth': 0.5, 'axes.spines.top': False,
        'axes.spines.right': False, 'xtick.major.width': 0.5, 'ytick.major.width': 0.5, 'legend.frameon': False,
        'lines.linewidth': 1.5, 'lines.markersize': 4, 'pdf.fonttype': 42, 'savefig.bbox': 'tight',
        'savefig.pad_inches': 0.02})


def figure(height=HEIGHT):
    setup()
    fig, ax = plt.subplots(figsize=(WIDTH, height))
    ax.grid(axis='y', color=GRID, linewidth=0.5)
    ax.set_axisbelow(True)
    return fig, ax


def name(config):
    return LABEL.get(config, config)


def save(fig, path):
    fig.savefig(path)
    plt.close(fig)
