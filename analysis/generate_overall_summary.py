#!/usr/bin/env python3
"""
Generate the 13-benchmark overall comparison chart directly from same-session raw JSON results:
- Zero hardcoded numbers
- Every benchmark row plots ONLY policies executed in the exact same session
- Includes GuardFIFO, eBPF S3-FIFO, Linux MGLRU, eBPF LFU (sampling), eBPF LHD, eBPF MRU (vs Linux LRU = 0%).

Output:
  docs/figures/guardfifo_overall_results.png
"""

import json
import os
import statistics
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-cache-ext")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
import numpy as np

REPO = Path(__file__).resolve().parents[1]
RES = REPO / "results"
OUT = REPO / "docs" / "figures" / "guardfifo_overall_results.png"
OUT.parent.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "figure.facecolor": "white",
    "axes.facecolor": "white",
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.14,
})

INK = "#1E293B"
MUTED = "#475569"

# Consistent color palette matching Slides 14, 16, 18, 21
POL_ORDER = [
    "cache_ext_as3fifo_v3",
    "cache_ext_s3fifo",
    "baseline_mglru",
    "cache_ext_sampling",
    "cache_ext_lhd",
    "cache_ext_mru",
]
POL_META = {
    "cache_ext_as3fifo_v3": ("GuardFIFO",          "#059669", "#064E3B"),
    "cache_ext_s3fifo":     ("eBPF S3-FIFO",       "#2563EB", "#1E3A8A"),
    "baseline_mglru":       ("Linux MGLRU",        "#0F766E", "#115E59"),
    "cache_ext_sampling":   ("eBPF LFU (sampling)","#F59E0B", "#92400E"),
    "cache_ext_lhd":        ("eBPF LHD",           "#E11D48", "#881337"),
    "cache_ext_mru":        ("eBPF MRU",           "#9333EA", "#581C87"),
}


def load_same_session_gains(json_path: Path, metric_key: str, higher_is_better: bool):
    data = json.load(open(json_path))
    runs = data if isinstance(data, list) else data.get("runs", [])
    by_pol = {}
    for r in runs:
        if r.get("status") != "OK":
            continue
        pol = r.get("policy_id") or r.get("policy")
        res = r.get("results", {})
        if metric_key in res:
            val = res[metric_key]
        elif metric_key == "runtime_sec" and "runtime" in res:
            val = res["runtime"]
        else:
            continue
        by_pol.setdefault(pol, []).append(float(val))

    means = {p: statistics.mean(vs) for p, vs in by_pol.items()}
    lru = means["baseline_lru"]
    gains = {}
    for pol in POL_ORDER:
        if pol in means:
            pct = (means[pol] - lru) / lru * 100.0
            gains[pol] = pct if higher_is_better else -pct
    return gains


def load_phase5_gains():
    meta = {
        "ext_pgbench_mixed":       ("PostgreSQL\npgbench", "pgbench_tps",      True),
        "ext_filebench_webserver": ("Filebench\nwebserver","ops_per_sec",      True),
        "ext_cloudphysics_trace":  ("CloudPhysics\nw100",  "throughput_ops_s", True),
        "ext_duckdb_tpch":         ("DuckDB\nTPC-H",       "runtime_sec",      False),
    }
    by_suite = {}
    for p in [
        RES / "guardfifo_unseen" / "phase5_unseen_4bench_n1" / "results.json",
        RES / "guardfifo_unseen" / "phase5_unseen_filebench_v2" / "results.json",
    ]:
        for r in json.load(open(p)):
            if r.get("status") != "OK":
                continue
            s = r["suite"]
            by_suite.setdefault(s, {})[r["policy_id"]] = r["results"]

    out = []
    for s in ["ext_pgbench_mixed", "ext_filebench_webserver", "ext_cloudphysics_trace", "ext_duckdb_tpch"]:
        label, key, hb = meta[s]
        m = by_suite[s]
        lru = float(m["baseline_lru"][key])
        gains = {}
        for pol in POL_ORDER:
            if pol in m:
                pct = (float(m[pol][key]) - lru) / lru * 100.0
                gains[pol] = pct if hb else -pct
        out.append((label, gains))
    return out


def plot_panel(ax, items, title, xlim, bar_h=0.145):
    labels = [it[0] for it in items]
    y_centers = np.arange(len(labels), dtype=float)

    for yi, (_, gains) in enumerate(items):
        present = [p for p in POL_ORDER if p in gains]
        n = len(present)
        # Center bars cleanly around yi
        offsets = (np.arange(n) - (n - 1) / 2.0) * bar_h
        for off, pol in zip(offsets, present):
            val = gains[pol]
            _, fc, ec = POL_META[pol]
            lw = 0.8 if pol == "cache_ext_as3fifo_v3" else 0.5
            ax.barh(yi + off, val, height=bar_h * 0.92, color=fc, edgecolor=ec, lw=lw, zorder=3)
            if pol == "cache_ext_as3fifo_v3":
                if val >= 0:
                    ax.text(val + 1.0, yi + off, f"{val:+.1f}%", va="center", ha="left",
                            fontsize=8.2, fontweight="bold", color="#047857", zorder=5)
                else:
                    ax.text(val - 1.0, yi + off, f"{val:+.1f}%", va="center", ha="right",
                            fontsize=8.2, fontweight="bold", color="#B91C1C", zorder=5)

    ax.axvline(0, color=INK, lw=1.1, zorder=4)
    ax.grid(axis="x", linestyle="--", alpha=0.35, zorder=0)
    ax.set_yticks(y_centers)
    ax.set_yticklabels(labels, fontsize=9.2, fontweight="bold", color=INK)
    ax.invert_yaxis()
    ax.set_xlim(*xlim)
    ax.set_xlabel("Δ Performa vs Linux LRU (%)", fontsize=9.0, color=MUTED, fontweight="bold")
    ax.set_title(title, fontsize=11.0, fontweight="bold", color=INK, pad=10)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def main():
    p4_specs = [
        ("filesearch",  RES / "guardfifo_main/phase4_v3_filesearch/results.json",   "runtime_sec",    False),
        ("YCSB-C",      RES / "guardfifo_main/phase4_v3_ycsb_c/results.json",       "throughput_avg", True),
        ("Uniform",     RES / "guardfifo_main/phase4_v3_uniform/results.json",      "throughput_avg", True),
        ("Twitter c34", RES / "guardfifo_head2head/phase4b_h2h_twitter_c34/results.json", "throughput_avg", True),
        ("Phase Shift", RES / "guardfifo_main/phase4_v3_phase_shift/results.json",  "runtime_sec",    False),
        ("YCSB-E",      RES / "guardfifo_main/phase4_v3_ycsb_e/results.json",       "throughput_avg", True),
        ("Twitter c17", RES / "guardfifo_head2head/phase4b_h2h_twitter_c17/results.json", "throughput_avg", True),
        ("YCSB-A",      RES / "guardfifo_main/phase4_v3_ycsb_a/results.json",       "throughput_avg", True),
        ("YCSB-D",      RES / "guardfifo_main/phase4_v3_ycsb_d/results.json",       "throughput_avg", True),
    ]
    p4_items = [(lbl, load_same_session_gains(path, key, hb)) for lbl, path, key, hb in p4_specs]
    p5_items = load_phase5_gains()

    fig, (ax1, ax2) = plt.subplots(
        1, 2, figsize=(13.2, 6.2), gridspec_kw={"width_ratios": [1.38, 1.0]}
    )
    fig.subplots_adjust(wspace=0.30, top=0.82, bottom=0.11)

    plot_panel(ax1, p4_items, "(a) Suite cache_ext & Phase Shift", xlim=(-28, 63), bar_h=0.145)
    plot_panel(ax2, p5_items, "(b) Benchmark Eksternal (Unseen)",  xlim=(-17, 39), bar_h=0.18)

    handles = [
        Patch(facecolor=POL_META[p][1], edgecolor=POL_META[p][2], lw=0.7, label=POL_META[p][0])
        for p in POL_ORDER
    ]
    fig.legend(
        handles=handles,
        loc="upper center", bbox_to_anchor=(0.5, 0.965),
        ncol=6, frameon=True, facecolor="#F8FAFC", edgecolor="#CBD5E1",
        fontsize=8.6, handlelength=1.4, columnspacing=1.1,
    )

    fig.savefig(OUT)
    plt.close(fig)
    print(f"Saved: {OUT}")


if __name__ == "__main__":
    main()
