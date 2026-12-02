"""Plot paired ACL and complete-verification times from the immutable replay results."""

from argparse import ArgumentParser
import csv
from pathlib import Path
import random

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
from matplotlib.lines import Line2D


def plot(directory):
    with (directory / 'paired-times.csv').open() as stream:
        rows = [row for row in csv.DictReader(stream) if row['control'] == 'False']
    networks = ['Base', '10xDevices', '10xLevels', '10xLevels-Dense']
    colors = ['#8993A4', '#087F8C']
    plt.rcParams.update({'font.size': 11, 'axes.spines.top': False, 'axes.spines.right': False,
                         'svg.fonttype': 'none'})
    figure, axes = plt.subplots(1, 2, figsize=(13, 5), layout='constrained')
    for axis, metric, title in zip(axes, ['acl_seconds', 'verification_seconds'],
                                   ['Firewall-policy verification', 'Complete verification · 12 check groups']):
        for i, network in enumerate(networks):
            subset = [row for row in rows if row['network'] == network]
            jitter = [random.Random(20261202 + k).uniform(-0.055, 0.055) for k in range(len(subset))]
            for version, shift, color in zip(['old', 'new'], [-0.16, 0.16], colors):
                values = [float(row[version + '_' + metric]) for row in subset]
                axis.scatter([i + shift + j for j in jitter], values, s=15, color=color,
                             alpha=0.6, edgecolors='none', zorder=3)
                axis.boxplot([values], positions=[i + shift], widths=0.21, showfliers=False,
                             patch_artist=True,
                             boxprops={'facecolor': color, 'alpha': 0.18, 'edgecolor': color},
                             medianprops={'color': '#17263D', 'linewidth': 1.8},
                             whiskerprops={'color': color}, capprops={'color': color})
        axis.set_xticks(range(4), ['Base', '10xDevices', '10xLevels', '10xLevels\nDense'])
        axis.set_yscale('log')
        axis.set_ylabel('Seconds · logarithmic scale')
        axis.set_title(title, fontweight='bold', pad=14)
        axis.grid(axis='y', alpha=0.16)
        axis.set_xlim(-0.5, 3.5)
    figure.legend(handles=[Line2D([], [], marker='o', linestyle='', color=color, label=label)
                           for color, label in zip(colors, ['Original ordered scans', 'Validated shared diagrams'])],
                  loc='outside upper center', ncol=2, frameon=False)
    figure.supxlabel('27 matched violation snapshots per topology · same CloudLab host and reserved CPU', fontsize=10)
    for suffix in ('png', 'svg', 'pdf'):
        figure.savefig(directory / ('verification-comparison.' + suffix), dpi=180)
    plt.close(figure)


if __name__ == '__main__':
    parser = ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    plot(parser.parse_args().directory.resolve())
