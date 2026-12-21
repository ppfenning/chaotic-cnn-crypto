#!/usr/bin/env python3
"""Generate publication-quality vector PDF figures for paper/main.tex.

Reads benchmark results from ../docs/benchmarks/summary.json and invokes
`cargo run --quiet --release -p chaos-bench --example export_attractors`
to plot real Q16.48 Fp64 / Q0.64 trajectories from chaos-core.

Usage:
    uv run --with matplotlib --with numpy python3 generate_figures.py
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np


PAPER_DIR = Path(__file__).resolve().parent
REPO_ROOT = PAPER_DIR.parent
SUMMARY_PATH = REPO_ROOT / "docs" / "benchmarks" / "summary.json"
FIG_DIR = PAPER_DIR / "figures"

# Color palette (homage to 2023 plotter.ipynb dodgerblue / purple for keys)
KEY1_COLOR = "#1E88E5"
KEY2_COLOR = "#7B2CBF"


def configure_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "serif",
            "font.size": 8.0,
            "axes.titlesize": 8.5,
            "axes.labelsize": 8.0,
            "xtick.labelsize": 7.0,
            "ytick.labelsize": 7.0,
            "legend.fontsize": 7.2,
            "axes.linewidth": 0.7,
            "grid.linewidth": 0.45,
            "grid.alpha": 0.35,
            "pdf.fonttype": 42,
            "ps.fonttype": 42,
        }
    )


def load_attractors() -> dict:
    raw = subprocess.check_output(
        [
            "cargo",
            "run",
            "--quiet",
            "--release",
            "-p",
            "chaos-bench",
            "--example",
            "export_attractors",
        ],
        cwd=REPO_ROOT,
        text=True,
    )
    return json.loads(raw)


def load_summary() -> dict:
    with SUMMARY_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def plot_fig1_attractors(data: dict) -> None:
    fig = plt.figure(figsize=(7.1, 3.85))

    # (a) Henon
    ax1 = fig.add_subplot(2, 3, 1)
    h1 = np.asarray(data["henon"]["key1"])
    h2 = np.asarray(data["henon"]["key2"])
    ax1.scatter(h1[:, 0], h1[:, 1], s=0.35, c=KEY1_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax1.scatter(h2[:, 0], h2[:, 1], s=0.35, c=KEY2_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax1.set_title("(a) Hénon (0x01, 2D)", pad=3)
    ax1.set_xlabel("$x$")
    ax1.set_ylabel("$y$")
    ax1.grid(True)

    # (b) Ikeda
    ax2 = fig.add_subplot(2, 3, 2)
    i1 = np.asarray(data["ikeda"]["key1"])
    i2 = np.asarray(data["ikeda"]["key2"])
    ax2.scatter(i1[:, 0], i1[:, 1], s=0.45, c=KEY1_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax2.scatter(i2[:, 0], i2[:, 1], s=0.45, c=KEY2_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax2.set_title("(b) Ikeda (0x02, 2D)", pad=3)
    ax2.set_xlabel("$x$")
    ax2.set_ylabel("$y$")
    ax2.grid(True)

    # (c) Lorenz 3D
    ax3 = fig.add_subplot(2, 3, 3, projection="3d")
    l1 = np.asarray(data["lorenz"]["key1"])
    l2 = np.asarray(data["lorenz"]["key2"])
    ax3.scatter(l1[:, 0], l1[:, 1], l1[:, 2], s=0.35, c=KEY1_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax3.scatter(l2[:, 0], l2[:, 1], l2[:, 2], s=0.35, c=KEY2_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax3.set_title("(c) Lorenz RK4 (0x03, 3D)", pad=2)
    ax3.set_xlabel("$x$", labelpad=-4)
    ax3.set_ylabel("$y$", labelpad=-4)
    ax3.set_zlabel("$z$", labelpad=-5)
    ax3.tick_params(labelsize=6.0, pad=-2)
    ax3.view_init(elev=22, azim=-58)

    # (d) Tinkerbell
    ax4 = fig.add_subplot(2, 3, 4)
    t1 = np.asarray(data["tinkerbell"]["key1"])
    t2 = np.asarray(data["tinkerbell"]["key2"])
    ax4.scatter(t1[:, 0], t1[:, 1], s=0.35, c=KEY1_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax4.scatter(t2[:, 0], t2[:, 1], s=0.35, c=KEY2_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax4.set_title("(d) Tinkerbell (0x04, 2D)", pad=5.5)
    ax4.set_xlabel("$x$")
    ax4.set_ylabel("$y$")
    ax4.grid(True)

    # (e) Logistic return map x_n vs x_{n+1}
    ax5 = fig.add_subplot(2, 3, 5)
    g1 = np.asarray(data["logistic"]["key1"])
    g2 = np.asarray(data["logistic"]["key2"])
    ax5.scatter(g1[:, 0], g1[:, 1], s=2.2, c=KEY1_COLOR, alpha=0.75, linewidths=0, rasterized=True)
    ax5.scatter(g2[:, 0], g2[:, 1], s=2.2, c=KEY2_COLOR, alpha=0.75, marker="x", linewidths=0.5, rasterized=True)
    ax5.set_title("(e) Logistic Return (0x05, Q0.64)", pad=5.5)
    ax5.set_xlabel("$x_n$")
    ax5.set_ylabel("$x_{n+1}$")
    ax5.set_xlim(0.0, 1.0)
    ax5.set_ylim(0.0, 1.0)
    ax5.grid(True)

    # (f) Chirikov Standard Map (theta, p) on [0, 2pi)^2
    ax6 = fig.add_subplot(2, 3, 6)
    c1 = np.asarray(data["chirikov"]["key1"])
    c2 = np.asarray(data["chirikov"]["key2"])
    ax6.scatter(c1[:, 0], c1[:, 1], s=0.45, c=KEY1_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax6.scatter(c2[:, 0], c2[:, 1], s=0.45, c=KEY2_COLOR, alpha=0.65, linewidths=0, rasterized=True)
    ax6.set_title("(f) Chirikov Standard (0x06, 2D)", pad=5.5)
    ax6.set_xlabel(r"$\theta$ (mod $2\pi$)")
    ax6.set_ylabel(r"$p$ (mod $2\pi$)")
    ax6.set_xlim(0.0, 2 * np.pi)
    ax6.set_ylim(0.0, 2 * np.pi)
    ax6.set_xticks([0, np.pi, 2 * np.pi])
    ax6.set_xticklabels(["0", r"$\pi$", r"$2\pi$"])
    ax6.set_yticks([0, np.pi, 2 * np.pi])
    ax6.set_yticklabels(["0", r"$\pi$", r"$2\pi$"])
    ax6.grid(True)

    # Shared legend at top
    handles = [
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=KEY1_COLOR, markersize=5.5, label="Key 1 (Q16.48 / Q0.64)"),
        plt.Line2D([0], [0], marker="o", color="w", markerfacecolor=KEY2_COLOR, markersize=5.5, label="Key 2 (Q16.48 / Q0.64)"),
    ]
    fig.legend(
        handles=handles,
        loc="upper center",
        ncol=2,
        frameon=False,
        bbox_to_anchor=(0.5, 1.015),
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.945), h_pad=1.15, w_pad=0.8)
    fig.savefig(FIG_DIR / "fig1_attractors.pdf", dpi=400, bbox_inches="tight")
    plt.close(fig)


def plot_fig2_cryptanalysis(summary: dict) -> None:
    fig, (ax_a, ax_b, ax_c) = plt.subplots(1, 3, figsize=(7.1, 2.75))

    scaling = summary["attack_3_scaling"]
    bits = np.array([row["bit_size"] for row in scaling], dtype=float)
    cheb = np.array([row["chebyshev_ops"] for row in scaling], dtype=float)
    latt = np.array([row["lattes_ops"] for row in scaling], dtype=float)
    ecc = np.array([row["ecc_ops"] for row in scaling], dtype=float)
    rsa = np.array([row["rsa_ops"] for row in scaling], dtype=float)
    bergamo_iters = float(summary["attack_1_bergamo"]["iterations"])
    sqrt_scale = 2.0 ** (0.5 * bits)

    # Panel (a): Log-scale crack operations at exact bit sizes
    ax_a.plot(bits, cheb, "o-", color="#1E88E5", lw=1.15, ms=4.0, label="ChebyshevFp (0.481)")
    ax_a.plot(
        bits,
        latt,
        "s-",
        color="#7B2CBF",
        lw=1.15,
        ms=4.0,
        markerfacecolor="white",
        markeredgewidth=1.15,
        label="LattesFp (0.493)",
    )
    ax_a.plot(bits, ecc, "^-", color="#2E7D32", lw=1.15, ms=4.0, label="ECC (0.530)")
    ax_a.plot(bits, 0.32 * sqrt_scale, "--", color="#555555", lw=0.95, label=r"$\propto 2^{b/2}$ slope guide")
    ax_a.plot(bits, rsa, "d-.", color="#FB8C00", lw=1.1, ms=3.5, label="Toy RSA Pollard-Brent")
    ax_a.axhline(
        bergamo_iters,
        color="#D32F2F",
        ls=":",
        lw=1.2,
        label="Attack 1 f64 Bergamo",
    )
    ax_a.set_yscale("log")
    ax_a.set_ylim(25, 6e5)
    ax_a.set_xticks(bits)
    ax_a.set_xlim(18.8, 37.2)
    ax_a.set_xlabel("Modulus Size $b$ (bits)")
    ax_a.set_ylabel("Attack Operations (log)")
    ax_a.set_title("(a) Asymmetric Crack Ops", pad=5)
    ax_a.grid(True, which="major")

    # Panel (b): Normalized DLP factor (Ops / 2^(b/2)) separating the 3 overlapping curves
    ax_b.plot(bits, cheb / sqrt_scale, "o-", color="#1E88E5", lw=1.35, ms=4.2)
    ax_b.plot(
        bits,
        latt / sqrt_scale,
        "s-",
        color="#7B2CBF",
        lw=1.35,
        ms=4.2,
        markerfacecolor="white",
        markeredgewidth=1.2,
    )
    ax_b.plot(bits, ecc / sqrt_scale, "^-", color="#2E7D32", lw=1.35, ms=4.2)
    ax_b.axhline(1.0, color="#555555", ls="--", lw=0.9)
    ax_b.set_xticks(bits)
    ax_b.set_xlim(19.0, 37.0)
    ax_b.set_ylim(0.58, 1.18)
    ax_b.set_xlabel("Modulus Size $b$ (bits)")
    ax_b.set_ylabel(r"Normalized Ops / $2^{b/2}$")
    ax_b.set_title("(b) Normalized DLP Factor", pad=5)
    ax_b.grid(True, which="major")

    # Panel (c): Attack 6 Reduced-Round CNN Sponge Diffusion
    rounds_data = summary["attack_6_differential"]["rounds"]
    r_vals = np.array([row["rounds"] for row in rounds_data], dtype=float)
    diff_flip = np.array([row["diff_bit_flip_ratio"] for row in rounds_data], dtype=float)
    lin_bias = np.array([row["max_linear_bias"] for row in rounds_data], dtype=float)

    ax_c.plot(r_vals, diff_flip, "o-", color="#1E88E5", lw=1.4, ms=4.2, label="Diff. bit-flip")
    ax_c.plot(r_vals, lin_bias, "s-", color="#D81B60", lw=1.4, ms=4.0, label="Max bias (MC ~0.04)")
    ax_c.axhline(0.5, color="#555555", ls="--", lw=0.9, label="Diff. ideal (0.50)")
    ax_c.axhline(0.040, color="#D81B60", ls=":", lw=0.8, alpha=0.65)
    ax_c.axvline(6.0, color="#2E7D32", ls=":", lw=1.15, label="BLOCK_ROUNDS=6")
    ax_c.set_xticks([0, 1, 2, 3, 4, 5, 6])
    ax_c.set_xlim(-0.3, 6.4)
    ax_c.set_ylim(-0.03, 0.57)
    ax_c.set_xlabel("CnnSponge Rounds")
    ax_c.set_ylabel("Ratio / Bias")
    ax_c.set_title("(c) Attack 6 Diffusion", pad=5)
    ax_c.grid(True)

    # External borderless legends cleanly above panels (zero overlap with plotted lines)
    handles_ab, labels_ab = ax_a.get_legend_handles_labels()
    fig.legend(
        handles_ab,
        labels_ab,
        loc="upper left",
        ncol=3,
        frameon=False,
        bbox_to_anchor=(0.02, 1.03),
        columnspacing=0.9,
        handletextpad=0.35,
        fontsize=6.5,
    )
    handles_c, labels_c = ax_c.get_legend_handles_labels()
    fig.legend(
        handles_c,
        labels_c,
        loc="upper right",
        ncol=2,
        frameon=False,
        bbox_to_anchor=(0.995, 1.03),
        columnspacing=0.7,
        handletextpad=0.35,
        fontsize=6.5,
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.82), w_pad=1.2)
    fig.savefig(FIG_DIR / "fig2_cryptanalysis.pdf", bbox_inches="tight")
    plt.close(fig)


def plot_fig4_scaling(summary: dict) -> None:
    fig, (ax_l, ax_r) = plt.subplots(1, 2, figsize=(7.1, 2.6))

    e2e = summary["end_to_end_files"]
    v1_rows = summary["v1_comparison"]

    series_spec = [
        ("PqHybridChaos + CNN-v2-6map", "PqHybrid + CNN-v2-6map", "#8E24AA", "o", "-"),
        ("Shielded-Quad-KEM + Shield-Cascade-2map", "Shield-Quad + Cascade-2map", "#1E88E5", "s", "-"),
        ("LattesFp + CNN-v2-2map", "LattesFp + CNN-v2-2map", "#00897B", "D", "--"),
        ("Shielded-Quad-KEM + Shield-Fast-ChaCha", "Shield-Quad + Fast-ChaCha", "#FB8C00", "^", "-"),
        ("RSA-3072-OAEP + AES-256-GCM", "RSA-3072 + AES-256-GCM", "#546E7A", "v", ":"),
        ("ECC-X25519 + ChaCha20-Poly1305", "X25519 + ChaCha20-Poly1305", "#2E7D32", "P", "-."),
    ]

    for alg_key, label, color, marker, ls in series_spec:
        rows = sorted((r for r in e2e if r["algorithm"] == alg_key), key=lambda r: r["size_bytes"])
        xs = np.array([r["size_bytes"] for r in rows], dtype=float)
        enc_ms = np.array([r["encrypt_ms"] for r in rows], dtype=float)
        kem_pct = np.array([r["kem_share_pct"] for r in rows], dtype=float)
        ax_l.plot(xs, enc_ms, linestyle=ls, marker=marker, color=color, lw=1.35, ms=4.0, label=label)
        ax_r.plot(xs, kem_pct, linestyle=ls, marker=marker, color=color, lw=1.35, ms=4.0, label=label)

    # Overlay 13 original 2023 Python v1 .wav benchmark points (exact binary MiB from v1_legacy.rs)
    v1_bytes = np.array([r["size_mb"] * 1_048_576.0 for r in v1_rows], dtype=float)
    v1_ms = np.array([r["v1_python_sec"] * 1_000.0 for r in v1_rows], dtype=float)
    ax_l.scatter(
        v1_bytes,
        v1_ms,
        marker="^",
        s=22,
        facecolors="none",
        edgecolors="#D32F2F",
        linewidths=0.95,
        zorder=5,
        label="2023 Python v1 (.wav, unauth.)",
    )

    # Format Left Panel (Log-Log Encryption Time)
    ax_l.set_xscale("log")
    ax_l.set_yscale("log")
    xticks_l = [1024, 65536, 1048576, 16777216, 268435456]
    xlabels_l = ["1 KiB", "64 KiB", "1 MiB", "16 MiB", "256 MiB"]
    ax_l.set_xticks(xticks_l)
    ax_l.set_xticklabels(xlabels_l)
    ax_l.set_xlabel("Payload Size (log)")
    ax_l.set_ylabel("Encrypt Time (ms, log)")
    ax_l.set_title("(a) Log-Log Scaling (v1–v3 & Standards)", pad=4)
    ax_l.grid(True, which="major")

    # Format Right Panel (KEM Share % Amortization)
    ax_r.set_xscale("log")
    xticks_r = [1024, 65536, 1048576, 10485760, 67108864]
    xlabels_r = ["1 KiB", "64 KiB", "1 MiB", "10 MiB", "64 MiB"]
    ax_r.set_xticks(xticks_r)
    ax_r.set_xticklabels(xlabels_r)
    ax_r.set_ylim(-3, 105)
    ax_r.set_xlabel("Payload Size (log)")
    ax_r.set_ylabel("KEM Share of Encrypt Time (%)")
    ax_r.set_title("(b) Asymmetric KEM Amortization Curve", pad=4)
    ax_r.grid(True, which="major")

    handles, labels = ax_l.get_legend_handles_labels()
    fig.legend(
        handles,
        labels,
        loc="upper center",
        ncol=4,
        frameon=False,
        bbox_to_anchor=(0.5, 1.07),
        columnspacing=1.0,
        handletextpad=0.4,
        fontsize=6.8,
    )

    fig.tight_layout(rect=(0.0, 0.0, 1.0, 0.90), w_pad=1.6)
    fig.savefig(FIG_DIR / "fig4_scaling.pdf", bbox_inches="tight")
    plt.close(fig)


def main() -> None:
    FIG_DIR.mkdir(parents=True, exist_ok=True)
    configure_style()
    attractors = load_attractors()
    summary = load_summary()
    plot_fig1_attractors(attractors)
    plot_fig2_cryptanalysis(summary)
    plot_fig4_scaling(summary)
    print(f"Generated figures in {FIG_DIR}")


if __name__ == "__main__":
    main()
