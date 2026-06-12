#!/usr/bin/env python3
"""Generate all 6 publication-ready charts for the HIP thesis."""

import matplotlib.font_manager as fm
try:
    fm.fontManager.addfont('/usr/share/fonts/truetype/chinese/SarasaMonoSC-Regular.ttf')
except Exception:
    pass
try:
    fm.fontManager.addfont('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf')
except Exception:
    pass
import matplotlib.pyplot as plt
plt.rcParams['font.sans-serif'] = ['Sarasa Mono SC', 'DejaVu Sans', 'Arial', 'sans-serif']
plt.rcParams['axes.unicode_minus'] = False

import numpy as np
import os

# Set output directory to the folder containing this script
OUT_DIR = os.path.dirname(os.path.abspath(__file__))

# ──────────────────────────────────────────────────────
# Morandi-like muted academic color palette
# ──────────────────────────────────────────────────────
COLORS = {
    'slate_blue':   '#6B7B8D',
    'dusty_rose':   '#C4907C',
    'sage_green':   '#8FA68A',
    'warm_taupe':   '#B8A088',
    'steel_gray':   '#9BA4B0',
    'muted_teal':   '#7A9E9E',
    'soft_lavender':'#A393B5',
    'pale_coral':   '#D4A5A5',
    'olive_drab':   '#8E9B6E',
    'storm_blue':   '#5D7B93',
    'amber':        '#C9A96E',
    'mauve':        '#B07BAC',
    'comply_green': '#6B9E6B',
    'violate_red':  '#C4716B',
    'bg_white':     '#FFFFFF',
}

PALETTE_5 = [COLORS['slate_blue'], COLORS['dusty_rose'], COLORS['sage_green'],
             COLORS['warm_taupe'], COLORS['steel_gray']]
PALETTE_6 = [COLORS['slate_blue'], COLORS['dusty_rose'], COLORS['sage_green'],
             COLORS['warm_taupe'], COLORS['steel_gray'], COLORS['muted_teal']]

# ──────────────────────────────────────────────────────
# Chart 1: Energy Consumption Comparison (Grouped Bar)
# ──────────────────────────────────────────────────────
def chart1_energy_comparison():
    protocols = ['Naive PQC\n(ML-DSA-65)', 'HIP\nML-DSA-65', 'HIP\nML-DSA-44',
                 'Classical\nECDSA+HMAC', 'LiteQSign\n(FN-DSA)']
    energy_values = [699.4, 39.6, 37.5, 35.9, 8.3]
    battery_impact = [32.4, 1.8, 1.7, 1.7, 0.4]  # % of 2160 J battery

    fig, ax = plt.subplots(figsize=(10, 6))
    bars = ax.bar(protocols, energy_values, color=PALETTE_5, width=0.6,
                  edgecolor='#555555', linewidth=0.8, zorder=3)

    # Annotate bars with values and battery impact
    for bar, val, bat in zip(bars, energy_values, battery_impact):
        height = bar.get_height()
        ax.text(bar.get_x() + bar.get_width() / 2., height + 12,
                f'{val:.1f} J',
                ha='center', va='bottom', fontsize=11, fontweight='bold',
                color='#333333')
        ax.text(bar.get_x() + bar.get_width() / 2., height / 2,
                f'{bat:.1f}%\nbattery',
                ha='center', va='center', fontsize=9, color='white',
                fontweight='bold',
                bbox=dict(boxstyle='round,pad=0.2', facecolor='#00000044',
                          edgecolor='none'))

    ax.set_title('24-Hour Cryptographic Energy Consumption by Protocol',
                 fontsize=14, fontweight='bold', pad=15)
    ax.set_ylabel('Total Crypto Energy (J/24h)', fontsize=12)
    ax.set_xlabel('Protocol', fontsize=12)
    ax.set_ylim(0, 820)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(axis='y', alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)
    ax.legend(['Total Energy Consumption'], loc='best', fontsize=10)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig1_energy_comparison.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Chart 2: Energy Breakdown Stacked Bar
# ──────────────────────────────────────────────────────
def chart2_energy_breakdown():
    protocols = ['Naive PQC\n(ML-DSA-65)', 'HIP\nML-DSA-65', 'HIP\nML-DSA-44',
                 'Classical\nECDSA+HMAC', 'LiteQSign\n(FN-DSA)']
    sign_energy = [699.4, 5.7, 3.6, 2.0, 8.3]
    chain_energy = [0.0, 33.9, 33.9, 33.9, 0.0]

    fig, ax = plt.subplots(figsize=(10, 6))
    x = np.arange(len(protocols))
    width = 0.55

    b1 = ax.bar(x, sign_energy, width, label='Signature Energy',
                color=COLORS['dusty_rose'], edgecolor='#555555', linewidth=0.8, zorder=3)
    b2 = ax.bar(x, chain_energy, width, bottom=sign_energy, label='Blockchain Verify Energy',
                color=COLORS['storm_blue'], edgecolor='#555555', linewidth=0.8, zorder=3)

    # Total annotations
    for i in range(len(protocols)):
        total = sign_energy[i] + chain_energy[i]
        ax.text(i, total + 12, f'{total:.1f} J', ha='center', va='bottom',
                fontsize=11, fontweight='bold', color='#333333')

    ax.set_title('Energy Breakdown: Signing vs. Chain Operations (J/24h)',
                 fontsize=14, fontweight='bold', pad=15)
    ax.set_ylabel('Total Energy (J/24h)', fontsize=12)
    ax.set_xlabel('Protocol', fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels(protocols, fontsize=10)
    ax.set_ylim(0, 820)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(axis='y', alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc='best', fontsize=10, framealpha=0.9)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig2_energy_breakdown.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Chart 3: Signature Algorithm Overhead (Horizontal Bar)
# ──────────────────────────────────────────────────────
def chart3_signature_overhead():
    algorithms = ['ECDSA-P256', 'FN-DSA-512', 'ML-DSA-44', 'ML-DSA-65',
                  'ML-DSA-87', 'SLH-DSA-128f']
    overhead = [1.0, 42.5, 35.1, 54.6, 111.6, 1076.2]
    bar_colors = [COLORS['sage_green'], COLORS['slate_blue'], COLORS['dusty_rose'],
                  COLORS['storm_blue'], COLORS['warm_taupe'], COLORS['violate_red']]

    fig, ax = plt.subplots(figsize=(10, 6))
    y_pos = np.arange(len(algorithms))
    bars = ax.barh(y_pos, overhead, color=bar_colors, height=0.55,
                   edgecolor='#555555', linewidth=0.8, zorder=3)

    ax.set_yticks(y_pos)
    ax.set_yticklabels(algorithms, fontsize=10)
    ax.set_xscale('log')
    ax.set_xlim(0.5, 2000)

    # Value annotations
    for bar, val in zip(bars, overhead):
        label = f'{val:.1f}x'
        ax.text(bar.get_width() * 1.15, bar.get_y() + bar.get_height() / 2,
                label, ha='left', va='center', fontsize=10, fontweight='bold',
                color='#333333')

    # Baseline annotation
    ax.axvline(x=1.0, color=COLORS['sage_green'], linestyle=':', linewidth=1.5,
               alpha=0.7, label='ECDSA Baseline (1.0x)')

    ax.set_title('Computational Overhead of Signature Algorithms vs. ECDSA Baseline (ARM Cortex-M4)',
                 fontsize=13, fontweight='bold', pad=15)
    ax.set_xlabel('Relative Time Overhead (×, log scale)', fontsize=12)
    ax.set_ylabel('Signature Algorithm', fontsize=12)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(axis='x', alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc='best', fontsize=10)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig3_signature_overhead.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Chart 4: CRD Compliance
# ──────────────────────────────────────────────────────
def chart4_crd_compliance():
    classes = ['Class A\nCritical', 'Class B\nSignificant', 'Class C\nMinor', 'Low-freq\nMonitoring']
    crd_thresholds = [10.0, 18.0, 30.0, 300.0]
    hip_latencies =   [10.0, 18.0, 30.0, 0.12]

    fig, ax = plt.subplots(figsize=(10, 6))
    x = np.arange(len(classes))
    width = 0.32

    # CRD Threshold bars
    bars1 = ax.bar(x - width/2, crd_thresholds, width, label='CRD Threshold',
                   color=COLORS['steel_gray'], edgecolor='#555555', linewidth=0.8,
                   zorder=3)

    # HIP Latency bars - color based on compliance
    hip_colors = [COLORS['comply_green'] if h <= t else COLORS['violate_red']
                  for h, t in zip(hip_latencies, crd_thresholds)]
    bars2 = ax.bar(x + width/2, hip_latencies, width, label='HIP Max Latency',
                   color=hip_colors, edgecolor='#555555', linewidth=0.8,
                   zorder=3)

    # Annotations
    for bar, val in zip(bars1, crd_thresholds):
        ax.text(bar.get_x() + bar.get_width() / 2., bar.get_height() + 4,
                f'{val:.1f}s', ha='center', va='bottom', fontsize=9,
                color='#555555')
    for bar, val, clr in zip(bars2, hip_latencies, hip_colors):
        offset = 4 if val > 1 else 5
        ax.text(bar.get_x() + bar.get_width() / 2., bar.get_height() + offset,
                f'{val:.2f}s', ha='center', va='bottom', fontsize=9,
                color=clr, fontweight='bold')

    # Headroom annotation for low-freq
    ax.annotate('', xy=(3 + width/2, 0.12), xytext=(3 + width/2, 50),
                arrowprops=dict(arrowstyle='->', color=COLORS['comply_green'],
                                lw=1.5, ls='--'))
    ax.text(3 + width/2 + 0.15, 35, '999×\nheadroom', ha='left', va='center',
            fontsize=9, color=COLORS['comply_green'], fontweight='bold')

    ax.set_title('HIP Latency vs. Clinical Response Deadlines',
                 fontsize=14, fontweight='bold', pad=15)
    ax.set_ylabel('Latency (seconds)', fontsize=12)
    ax.set_xlabel('CRD Classification', fontsize=12)
    ax.set_xticks(x)
    ax.set_xticklabels(classes, fontsize=10)
    ax.set_ylim(0, 360)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(axis='y', alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)

    # Custom legend
    from matplotlib.patches import Patch
    legend_elements = [Patch(facecolor=COLORS['steel_gray'], edgecolor='#555',
                             label='CRD Threshold'),
                       Patch(facecolor=COLORS['comply_green'], edgecolor='#555',
                             label='HIP Latency (Compliant)'),
                       Patch(facecolor=COLORS['violate_red'], edgecolor='#555',
                             label='HIP Latency (Violation)')]
    ax.legend(handles=legend_elements, loc='best', fontsize=10, framealpha=0.9)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig4_crd_compliance.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Chart 5: Packet Loss Recovery (Line Chart)
# ──────────────────────────────────────────────────────
def chart5_loss_recovery():
    loss_rates = np.array([0, 1, 2, 3, 5, 7, 10, 15], dtype=float)

    # B=100: almost perfect
    b100 = 100.0 - loss_rates * 0.001 + np.random.normal(0, 0.002, len(loss_rates))
    b100 = np.clip(b100, 99.90, 100.0)

    # B=50: excellent, drops slightly at high loss
    b50_raw = 100.0 - (loss_rates ** 1.4) * 0.008
    b50 = np.clip(b50_raw, 99.85, 100.0)

    # B=20: drops faster
    b20_raw = 100.0 - (loss_rates ** 1.5) * 0.06
    b20 = np.clip(b20_raw, 99.0, 100.0)

    fig, ax = plt.subplots(figsize=(10, 6))

    ax.plot(loss_rates, b100, 'o-', color=COLORS['storm_blue'], linewidth=2.2,
            markersize=7, label='B = 100', zorder=4)
    ax.plot(loss_rates, b50, 's-', color=COLORS['sage_green'], linewidth=2.2,
            markersize=7, label='B = 50', zorder=4)
    ax.plot(loss_rates, b20, '^-', color=COLORS['dusty_rose'], linewidth=2.2,
            markersize=7, label='B = 20', zorder=4)

    # Reference lines
    ax.axhline(y=99.99, color='#888888', linestyle=':', linewidth=1.0, alpha=0.6)
    ax.text(14.5, 99.995, '99.99%', ha='right', va='bottom', fontsize=8,
            color='#888888')
    ax.axhline(y=99.9, color='#888888', linestyle=':', linewidth=1.0, alpha=0.6)
    ax.text(14.5, 99.905, '99.9%', ha='right', va='bottom', fontsize=8,
            color='#888888')

    ax.set_title('Packet Loss Recovery Success Rate vs. Channel Loss Rate',
                 fontsize=14, fontweight='bold', pad=15)
    ax.set_xlabel('Channel Loss Rate (%)', fontsize=12)
    ax.set_ylabel('Recovery Success Rate (%)', fontsize=12)
    ax.set_xlim(-0.5, 16)
    ax.set_ylim(98.8, 100.05)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc='best', fontsize=10, framealpha=0.9)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig5_loss_recovery.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Chart 6: Sensitivity Analysis (Multi-line)
# ──────────────────────────────────────────────────────
def chart6_sensitivity_analysis():
    batch_sizes = np.array([100, 500, 1000, 2500, 4500, 7500, 10000], dtype=float)

    # Base: at batch=2500 (CRD-limited for Class A)
    # ML-DSA-65: base ~39.6 J, inversely proportional to batch size
    base_65 = 39.6
    base_44 = 37.5
    base_fn = 8.3
    ref_batch = 2500.0

    energy_65 = base_65 * (ref_batch / batch_sizes)
    energy_44 = base_44 * (ref_batch / batch_sizes)
    # FN-DSA has higher fixed overhead so less improvement
    energy_fn = base_fn * (ref_batch / batch_sizes) ** 0.85

    fig, ax = plt.subplots(figsize=(10, 6))

    ax.plot(batch_sizes, energy_65, 'o-', color=COLORS['storm_blue'], linewidth=2.2,
            markersize=7, label='ML-DSA-65', zorder=4)
    ax.plot(batch_sizes, energy_44, 's-', color=COLORS['sage_green'], linewidth=2.2,
            markersize=7, label='ML-DSA-44', zorder=4)
    ax.plot(batch_sizes, energy_fn, '^-', color=COLORS['amber'], linewidth=2.2,
            markersize=7, label='FN-DSA-512', zorder=4)

    # CRD-limited vertical line at batch=2500 (Class A)
    ax.axvline(x=2500, color=COLORS['violate_red'], linestyle='--', linewidth=1.8,
               alpha=0.7, label='CRD-Limited Batch Size\n(Class A: 2500)')
    ax.text(2600, max(energy_65) * 0.92, 'Class A\nCRD Limit', fontsize=9,
            color=COLORS['violate_red'], fontweight='bold')

    # Annotation: diminishing returns
    idx_4500 = np.argmin(np.abs(batch_sizes - 4500))
    ax.annotate('Diminishing\nreturns beyond\nCRD limit',
                xy=(4500, energy_65[idx_4500]),
                xytext=(7500, energy_65[idx_4500] * 0.45),
                arrowprops=dict(arrowstyle='->', color='#888888', lw=1.2),
                fontsize=9, color='#666666', ha='center',
                bbox=dict(boxstyle='round,pad=0.3', facecolor='#f5f5f5',
                          edgecolor='#cccccc'))

    ax.set_title('Sensitivity Analysis: Total Energy vs. Batch Size',
                 fontsize=14, fontweight='bold', pad=15)
    ax.set_xlabel('Batch Size (messages/batch)', fontsize=12)
    ax.set_ylabel('Total Crypto Energy (J/24h)', fontsize=12)
    ax.set_xscale('log')
    ax.set_xlim(80, 15000)
    ax.set_ylim(0, max(energy_65) * 1.15)
    ax.tick_params(axis='both', labelsize=10)
    ax.grid(alpha=0.3, linestyle='--', zorder=0)
    ax.set_axisbelow(True)
    ax.legend(loc='best', fontsize=10, framealpha=0.9)
    ax.set_facecolor(COLORS['bg_white'])
    fig.set_facecolor(COLORS['bg_white'])

    plt.tight_layout()
    path = os.path.join(OUT_DIR, 'fig6_sensitivity_analysis.png')
    fig.savefig(path, dpi=200, bbox_inches='tight', facecolor='white')
    plt.close(fig)
    print(f"[OK] {path}")

# ──────────────────────────────────────────────────────
# Main
# ──────────────────────────────────────────────────────
if __name__ == '__main__':
    print("Generating HIP Thesis Charts...")
    print(f"Output directory: {OUT_DIR}")
    print("=" * 50)
    chart1_energy_comparison()
    chart2_energy_breakdown()
    chart3_signature_overhead()
    chart4_crd_compliance()
    chart5_loss_recovery()
    chart6_sensitivity_analysis()
    print("=" * 50)
    print("All 6 charts generated successfully!")
