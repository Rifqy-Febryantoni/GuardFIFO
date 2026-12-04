#!/usr/bin/env python3
"""
Ultra-minimal, visual-first diagram of GuardFIFO:
- Zero explanatory sentences or parenthetical descriptions
- Visualizes Normal (Tail) vs Scan (Head) admission directly with arrows
- Visualizes Main Scan-Guard with a crisp vector shield icon
- Clean Ghost List and Window Feedback Controller boxes with zero crossing arrows.

Output:
  docs/figures/guardfifo_architecture.png
"""

import os
from pathlib import Path

os.environ.setdefault("MPLCONFIGDIR", "/tmp/matplotlib-cache-ext")

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patheffects as pe
from matplotlib.patches import FancyBboxPatch, FancyArrowPatch, Polygon

OUT_PATH = Path(__file__).resolve().parents[1] / "docs" / "figures" / "guardfifo_architecture.png"
OUT_PATH.parent.mkdir(parents=True, exist_ok=True)

plt.rcParams.update({
    "font.family": "DejaVu Sans",
    "figure.facecolor": "white",
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.14,
})

# Pastel palette matching Slides 7-10
INK = "#1E293B"
MUTED = "#64748B"

BLUE_BG = "#EFF6FF"
BLUE_BD = "#60A5FA"
BLUE_FILL = "#3B82F6"
BLUE_TXT = "#1E40AF"

GREEN_BG = "#ECFDF5"
GREEN_BD = "#34D399"
GREEN_FILL = "#10B981"
GREEN_TXT = "#065F46"

RED_FILL = "#EF4444"
RED_TXT = "#B91C1C"

AMBER_BD = "#D97706"
AMBER_BG = "#FEF3C7"
AMBER_TXT = "#B45309"

PURPLE_BG = "#F5F3FF"
PURPLE_BD = "#A78BFA"
PURPLE_FILL = "#8B5CF6"
PURPLE_TXT = "#5B21B6"

SLATE_BG = "#F8FAFC"
SLATE_BD = "#94A3B8"


def rbox(ax, x, y, w, h, fc="white", ec=SLATE_BD, lw=1.4, r=0.022, ls="-", zorder=2):
    p = FancyBboxPatch(
        (x, y), w, h,
        boxstyle=f"round,pad=0.0,rounding_size={r}",
        facecolor=fc, edgecolor=ec, linewidth=lw, linestyle=ls, zorder=zorder,
    )
    ax.add_patch(p)
    return p


def tile(ax, x, y, w, h, fc, text, sub="", fs=8.8, sub_color=MUTED):
    rbox(ax, x, y, w, h, fc=fc, ec=fc, lw=0.9, r=0.018, zorder=4)
    ax.text(x + w / 2, y + h / 2, text, ha="center", va="center",
            color="white", fontsize=fs, fontweight="bold", zorder=5)
    if sub:
        ax.text(x + w / 2, y - 0.016, sub, ha="center", va="top",
                color=sub_color, fontsize=7.4, zorder=5)


def arrow(ax, p1, p2, color=INK, lw=1.7, rad=0.0, ls="-", ms=11, style="-|>", zorder=6):
    a = FancyArrowPatch(
        p1, p2,
        connectionstyle=f"arc3,rad={rad}",
        arrowstyle=style, mutation_scale=ms,
        color=color, linewidth=lw, linestyle=ls, zorder=zorder,
    )
    ax.add_patch(a)
    return a


def draw_shield(ax, cx, cy, s=0.028, fc="#DCFCE7", ec="#15803D"):
    """Draw a clean minimalist shield icon centered at (cx, cy)."""
    # Account for figure aspect ratio (7.8 / 4.8 = 1.625) so shield looks proportional
    wx = s * 0.72
    hy = s * 1.15
    pts = [
        (cx, cy + hy),
        (cx + wx, cy + hy * 0.55),
        (cx + wx * 0.85, cy - hy * 0.25),
        (cx, cy - hy),
        (cx - wx * 0.85, cy - hy * 0.25),
        (cx - wx, cy + hy * 0.55),
    ]
    poly = Polygon(pts, closed=True, facecolor=fc, edgecolor=ec, linewidth=1.5, zorder=6)
    ax.add_patch(poly)
    # Checkmark inside shield
    ax.plot(
        [cx - wx * 0.36, cx - wx * 0.05, cx + wx * 0.40],
        [cy - hy * 0.05, cy - hy * 0.34, cy + hy * 0.28],
        color=ec, lw=1.6, solid_capstyle="round", solid_joinstyle="round", zorder=7,
    )


def build():
    fig, ax = plt.subplots(figsize=(7.8, 4.8))
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    # ---- Title (clean, single line) ----
    ax.text(0.50, 0.945, "GuardFIFO (Adaptive Multi-FIFO)",
            ha="center", va="center", fontsize=13.5, fontweight="bold", color=INK)
    ax.plot([0.04, 0.96], [0.895, 0.895], color="#E2E8F0", lw=1.0)

    # ---- New Page Input (Left) ----
    rbox(ax, 0.025, 0.555, 0.105, 0.135, fc=SLATE_BG, ec="#64748B", lw=1.3, r=0.018)
    ax.text(0.0775, 0.6225, "New\nPage", ha="center", va="center",
            fontsize=8.6, fontweight="bold", color=INK)

    # ---- SMALL QUEUE (5%-10%) ----
    rbox(ax, 0.210, 0.470, 0.275, 0.310, fc=BLUE_BG, ec=BLUE_BD, lw=1.5, r=0.024)
    ax.text(0.3475, 0.742, "Small Queue (5%–10%)",
            ha="center", va="center", fontsize=9.0, fontweight="bold", color=BLUE_TXT)

    ax.text(0.282, 0.694, "HEAD", ha="center", va="center", fontsize=6.9, fontweight="bold", color=RED_TXT)
    ax.text(0.413, 0.694, "TAIL", ha="center", va="center", fontsize=6.9, fontweight="bold", color=BLUE_TXT)

    tile(ax, 0.230, 0.548, 0.104, 0.118, RED_FILL, "0 hits", sub="evict", sub_color=RED_TXT)
    tile(ax, 0.361, 0.548, 0.104, 0.118, GREEN_FILL, "Reused", sub="promote", sub_color=GREEN_TXT)

    # ---- Normal (TAIL) vs Scan (HEAD) Visual Arrows into Small Queue ----
    # Normal -> up & over cleanly into Small TAIL
    ax.plot([0.0775, 0.0775, 0.413], [0.692, 0.828, 0.828], color=BLUE_FILL, lw=1.8, zorder=6)
    arrow(ax, (0.413, 0.828), (0.413, 0.784), color=BLUE_FILL, lw=1.8, ms=11)
    ax.text(0.245, 0.842, "Normal", ha="center", va="bottom",
            fontsize=7.8, fontweight="bold", color=BLUE_TXT)

    # Scan -> straight into Small HEAD (right next to evict)
    arrow(ax, (0.132, 0.612), (0.226, 0.612), color=AMBER_BD, lw=1.9, ls="--", ms=11)
    ax.text(0.172, 0.630, "Scan", ha="center", va="bottom",
            fontsize=7.8, fontweight="bold", color=AMBER_TXT)

    # ---- MAIN QUEUE (90%-95%) ----
    rbox(ax, 0.585, 0.470, 0.385, 0.310, fc=GREEN_BG, ec=GREEN_BD, lw=1.5, r=0.024)
    ax.text(0.755, 0.742, "Main Queue (90%–95%)",
            ha="center", va="center", fontsize=9.0, fontweight="bold", color=GREEN_TXT)

    # Vector shield icon in top-right of Main Queue (visual Scan-Guard protection)
    draw_shield(ax, 0.928, 0.736, s=0.030)

    tile(ax, 0.608, 0.548, 0.102, 0.118, GREEN_FILL, "Hot", sub="fast-exit", sub_color=GREEN_TXT)
    tile(ax, 0.726, 0.548, 0.102, 0.118, BLUE_FILL, "Warm", sub="cool", sub_color=MUTED)
    tile(ax, 0.844, 0.548, 0.102, 0.118, RED_FILL, "0 hits", sub="evict", sub_color=RED_TXT)

    # ---- Arrows between Small & Main ----
    arrow(ax, (0.488, 0.642), (0.581, 0.642), color=GREEN_TXT, lw=1.9, ms=11)
    ax.text(0.535, 0.664, "Promote", ha="center", va="bottom",
            fontsize=7.7, fontweight="bold", color=GREEN_TXT)

    arrow(ax, (0.493, 0.562), (0.577, 0.562), color=BLUE_TXT, lw=1.5, ls=":", ms=9, style="<|-|>")
    ax.text(0.535, 0.538, "Resize", ha="center", va="top",
            fontsize=7.3, fontweight="bold", color=BLUE_TXT)

    # ---- GHOST LIST (aligned under Small Queue, clean minimal text) ----
    rbox(ax, 0.210, 0.255, 0.275, 0.105, fc=PURPLE_BG, ec=PURPLE_BD, lw=1.4, r=0.020, ls="--")
    ax.text(0.3475, 0.3075, "Ghost List",
            ha="center", va="center", fontsize=9.2, fontweight="bold", color=PURPLE_TXT)

    # Evict: Small HEAD -> Ghost List
    arrow(ax, (0.282, 0.468), (0.282, 0.364), color=PURPLE_FILL, lw=1.7, ms=10)
    ax.text(0.292, 0.416, "Evict", ha="left", va="center",
            fontsize=7.4, fontweight="bold", color=PURPLE_TXT)

    # Ghost Hit: Ghost List -> Main Queue (clean curve with crisp white halo over dashed line)
    gh_arr = arrow(ax, (0.487, 0.308), (0.655, 0.466), color=PURPLE_FILL, lw=1.8, rad=0.18, ms=10, zorder=8)
    gh_arr.set_path_effects([pe.Stroke(linewidth=4.2, foreground="white"), pe.Normal()])
    ax.text(0.618, 0.352, "Ghost Hit", ha="left", va="center",
            fontsize=7.4, fontweight="bold", color=PURPLE_TXT)

    # ---- WINDOW FEEDBACK CONTROLLER (clean bottom bar, minimal text) ----
    rbox(ax, 0.210, 0.055, 0.760, 0.105, fc=SLATE_BG, ec=SLATE_BD, lw=1.4, r=0.020)
    ax.text(0.590, 0.1075, "Window Feedback Controller",
            ha="center", va="center", fontsize=9.4, fontweight="bold", color=INK)

    # ---- Clean Visual Control Lines (ZERO Crossings!) ----
    # 1. Telemetry from Ghost List down to Controller
    arrow(ax, (0.3475, 0.252), (0.3475, 0.164), color="#64748B", lw=1.5, ms=10)

    # 2. Resize control: Controller straight UP to Resize arrow (open vertical gap at x=0.535)
    arrow(ax, (0.535, 0.164), (0.535, 0.512), color=BLUE_FILL, lw=1.5, ls="--", ms=10)

    # 3. Scan-Guard control (Right): Controller straight UP to Main Queue Shield
    arrow(ax, (0.860, 0.164), (0.860, 0.466), color=AMBER_BD, lw=1.6, ls="--", ms=10)
    ax.text(0.872, 0.310, "Shield", ha="left", va="center",
            fontsize=7.5, fontweight="bold", color=AMBER_TXT)

    # 4. Scan-Guard control (Left): Controller left -> up to Scan HEAD-insert arrow
    ax.plot([0.208, 0.172, 0.172], [0.1075, 0.1075, 0.585], color=AMBER_BD, lw=1.6, ls="--", zorder=5)
    arrow(ax, (0.172, 0.575), (0.172, 0.606), color=AMBER_BD, lw=1.6, ls="--", ms=9)
    ax.text(0.160, 0.310, "Scan-\nGuard", ha="right", va="center",
            fontsize=7.5, fontweight="bold", color=AMBER_TXT)

    fig.savefig(OUT_PATH)
    plt.close(fig)
    print(f"Saved: {OUT_PATH}")


if __name__ == "__main__":
    build()
