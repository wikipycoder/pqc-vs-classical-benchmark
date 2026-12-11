"""Draw the result charts into results/figures/ from the CSV files."""

from __future__ import annotations

import csv
import math
import os

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.join(HERE, "..", "results")
FIG = os.path.join(RESULTS, "figures")

PQ, CL, HY = "#257de0", "#f47230", "#00b894"   # post-quantum, classical, hybrid
INK, INK2, GRID = "#1f1f1f", "#6b6b6b", "#e7e7e7"
COLOR = {"Post-quantum": PQ, "Classical": CL, "Hybrid": HY}

plt.rcParams.update({
    "font.size": 10, "axes.edgecolor": INK2, "axes.labelcolor": INK,
    "xtick.color": INK2, "ytick.color": INK, "axes.titleweight": "bold",
    "axes.titlesize": 11, "axes.spines.top": False, "axes.spines.right": False,
    "figure.dpi": 150, "savefig.bbox": "tight",
})


def read(name):
    with open(os.path.join(RESULTS, name)) as f:
        return list(csv.DictReader(l for l in f if not l.startswith("#")))


def legend(ax, loc="lower right", families=("Post-quantum", "Classical",
                                              "Hybrid")):
    ax.legend(handles=[Patch(color=COLOR[f], label=f) for f in families],
              frameon=False, loc=loc)


def fig_legend(fig, families=("Post-quantum", "Classical", "Hybrid")):
    fig.legend(handles=[Patch(color=COLOR[f], label=f) for f in families],
               frameon=False, loc="lower center", ncol=len(families),
               bbox_to_anchor=(0.5, -0.13))


def fmt_us(v):
    return f"{v / 1000:.1f} ms" if v >= 1000 else f"{v:.0f} µs"


def hbars(ax, names, values, families, fmt, log=False):
    y = range(len(names))
    ax.barh(y, values, color=[COLOR[f] for f in families], height=0.62,
            edgecolor="white", linewidth=2)
    ax.set_yticks(list(y), names)
    ax.invert_yaxis()
    if log:
        ax.set_xscale("log")
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.tick_params(axis="y", length=0)
    xmax = max(values)
    for i, v in enumerate(values):
        x = v * 1.08 if log else v + xmax * 0.01
        ax.text(x, i, fmt(v), va="center", fontsize=8.5, color=INK)
    if log:
        ax.set_xlim(min(values) / 2, xmax * 6)
    else:
        ax.set_xlim(0, xmax * 1.18)


def sizes_chart():
    rows = read("sizes.csv")
    fig, axes = plt.subplots(1, 2, figsize=(13, 4.2))
    fig.subplots_adjust(wspace=0.55)
    for ax, typ, title in [
        (axes[0], "KEM", "Key exchange: public key + ciphertext (bytes)"),
        (axes[1], "Signature", "Signatures: signature size (bytes)"),
    ]:
        r = [x for x in rows if x["type"] == typ]
        if typ == "KEM":
            vals = [int(x["public_key_bytes"]) +
                    int(x["ciphertext_or_signature_bytes"]) for x in r]
        else:
            vals = [int(x["ciphertext_or_signature_bytes"]) for x in r]
        hbars(ax, [x["algorithm"] for x in r], vals, [x["family"] for x in r],
              lambda v: f"{v:,} B")
        ax.set_title(title, loc="left")
    fig_legend(fig)
    fig.suptitle("Post-quantum algorithms send much more data",
                 x=0.01, ha="left", fontsize=13, fontweight="bold")
    fig.savefig(os.path.join(FIG, "sizes.png"))
    plt.close(fig)


def timing_chart(typ, ops, fname, title):
    rows = [r for r in read("timings.csv") if r["type"] == typ]
    fig, axes = plt.subplots(1, len(ops), figsize=(14, 4.2), sharey=True)
    for ax, op in zip(axes, ops):
        r = [x for x in rows if x["operation"] == op]
        hbars(ax, [x["algorithm"] for x in r],
              [float(x["median_us"]) for x in r], [x["family"] for x in r],
              fmt_us, log=True)
        ax.set_title(op, loc="left")
        ax.set_xlabel("median time (log scale)", color=INK2)
    fig_legend(fig)
    fig.suptitle(title, x=0.01, ha="left", fontsize=13, fontweight="bold")
    fig.savefig(os.path.join(FIG, fname))
    plt.close(fig)


def v2x_message_chart():
    rows = read("v2x_message_sizes.csv")
    fig, ax = plt.subplots(figsize=(9, 3.6))
    hbars(ax, [r["algorithm"] for r in rows],
          [int(r["msg_with_certificate_bytes"]) for r in rows],
          [r["family"] for r in rows], lambda v: f"{v:,} B")
    ax.axvline(1500, color=INK, linewidth=1, linestyle="--")
    ax.text(1580, 3.5, "1,500 B packet limit", va="center", fontsize=8.5,
            color=INK)
    ax.set_title("Signed V2X safety message with certificate attached (bytes)",
                 loc="left")
    legend(ax)
    fig.savefig(os.path.join(FIG, "v2x_message_size.png"))
    plt.close(fig)


def v2x_load_chart():
    rows = read("v2x_intersection_load.csv")
    algos = list(dict.fromkeys(r["algorithm"] for r in rows))
    styles = ["-", "--", ":"]
    fig, ax = plt.subplots(figsize=(9, 4.6))
    seen = {"Post-quantum": 0, "Classical": 0, "Hybrid": 0}
    ends = []
    for a in algos:
        r = [x for x in rows if x["algorithm"] == a]
        fam = r[0]["family"]
        ls = styles[seen[fam] % 3]
        seen[fam] += 1
        xs = [int(x["vehicles"]) for x in r]
        ys = [float(x["channel_utilisation_pct"]) for x in r]
        ax.plot(xs, ys, color=COLOR[fam], linewidth=2, linestyle=ls,
                marker="o", markersize=5, markeredgecolor="white")
        ends.append((ys[-1], a))
    # direct labels at line ends; classical lines overlap, so merge them
    labelled = {}
    for y, a in ends:
        labelled.setdefault(round(y), []).append(a)
    placed = []
    for y in sorted(labelled):
        # nudge off the 100% line, and keep labels at least 45 points apart
        ty = y - 60 if abs(y - 100) < 40 else y
        if placed and ty - placed[-1] < 45:
            ty = placed[-1] + 45
        placed.append(ty)
        ax.text(208, ty, " / ".join(labelled[y]), va="center", fontsize=8.5,
                color=INK)
    ax.axhline(100, color=INK, linewidth=1, linestyle="--")
    ax.text(55, 125, "100% = channel full", fontsize=8.5, color=INK)
    ax.set_xlabel("vehicles in range of the intersection", color=INK2)
    ax.set_ylabel("channel utilisation (%)", color=INK2)
    ax.set_xticks([20, 50, 100, 200])
    ax.set_xlim(10, 260)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_title("Estimated radio channel load from signed safety messages "
                 "(10 Hz, 6 Mbps)", loc="left")
    fams = list(dict.fromkeys(r["family"] for r in rows))
    ax.legend(handles=[Patch(color=COLOR[f], label=f) for f in fams],
              frameon=False, loc="upper left", bbox_to_anchor=(0, 0.93))
    fig.savefig(os.path.join(FIG, "v2x_channel_load.png"))
    plt.close(fig)


def summary_chart():
    """One-glance figure: how many times bigger or slower PQC is than the
    classical algorithm it replaces (1x = same)."""
    t = {(r["algorithm"], r["operation"]): float(r["median_us"])
         for r in read("timings.csv")}
    sz = {r["algorithm"]: r for r in read("sizes.csv")}
    msg = {r["algorithm"]: r for r in read("v2x_message_sizes.csv")}
    load = {(r["algorithm"], r["vehicles"]): float(r["channel_utilisation_pct"])
            for r in read("v2x_intersection_load.csv")}
    wire = lambda a: (int(sz[a]["public_key_bytes"])
                      + int(sz[a]["ciphertext_or_signature_bytes"]))
    items = [
        ("TIME  ML-KEM-768 vs X25519: encapsulate",
         t[("ML-KEM-768", "encaps")] / t[("X25519", "encaps")]),
        ("TIME  ML-KEM-768 vs X25519: decapsulate",
         t[("ML-KEM-768", "decaps")] / t[("X25519", "decaps")]),
        ("TIME  ML-DSA-44 vs ECDSA P-256: verify",
         t[("ML-DSA-44", "verify")] / t[("ECDSA P-256", "verify")]),
        ("TIME  ML-DSA-44 vs ECDSA P-256: sign",
         t[("ML-DSA-44", "sign")] / t[("ECDSA P-256", "sign")]),
        ("SIZE  signed V2X message with certificate",
         int(msg["ML-DSA-44"]["msg_with_certificate_bytes"])
         / int(msg["ECDSA P-256"]["msg_with_certificate_bytes"])),
        ("SIZE  key exchange bytes on the wire",
         wire("ML-KEM-768") / wire("X25519")),
        ("SIZE  signature",
         int(sz["ML-DSA-44"]["ciphertext_or_signature_bytes"])
         / int(sz["ECDSA P-256"]["ciphertext_or_signature_bytes"])),
    ]
    names = [i[0] for i in items]
    vals = [i[1] for i in items]
    fig, ax = plt.subplots(figsize=(10, 4.4))
    y = list(range(len(items)))
    ax.barh(y, vals, color=PQ, height=0.6, edgecolor="white", linewidth=2)
    ax.set_yticks(y, names)
    ax.invert_yaxis()
    ax.set_xscale("log")
    ax.set_xlim(0.3, 120)
    ax.set_xticks([0.5, 1, 2, 5, 10, 20, 50, 100],
                  ["0.5x", "1x", "2x", "5x", "10x", "20x", "50x", "100x"])
    ax.minorticks_off()
    ax.axvline(1, color=INK, linewidth=1)
    ax.text(1.05, -0.75, "1x = same as classical", fontsize=8.5, color=INK)
    ax.axhline(3.5, color=GRID, linewidth=1.2)
    for i, v in enumerate(vals):
        ax.text(max(v, 1) * 1.1, i, f"{v:.1f}x" if v < 10 else f"{v:.0f}x",
                va="center", fontsize=9, color=INK, fontweight="bold")
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel("post-quantum cost relative to classical (log scale)",
                  color=INK2)
    t_max = math.ceil(max(v for n, v in items if n.startswith("TIME")))
    sz = [v for n, v in items if n.startswith("SIZE")]
    fig.suptitle(f"Post-quantum cost at a glance: time within {t_max}x of "
                 f"classical, size {min(sz):.0f}x to {max(sz):.0f}x larger",
                 x=0.01, ha="left", fontsize=12.5, fontweight="bold")
    fig.savefig(os.path.join(FIG, "summary.png"))
    plt.close(fig)
    return dict(zip(names, vals))


def mitigation_chart():
    rows = read("mitigation.csv")
    fig, ax = plt.subplots(figsize=(10, 3.9))
    names = [r["scheme"] for r in rows]
    vals = [float(r["load_pct_100_vehicles"]) for r in rows]
    y = list(range(len(rows)))
    ax.barh(y, vals, color=[COLOR[r["family"]] for r in rows], height=0.6,
            edgecolor="white", linewidth=2)
    ax.set_yticks(y, names)
    ax.invert_yaxis()
    ax.axvline(100, color=INK, linewidth=1, linestyle="--")
    ax.text(103, 0.5, "channel full", fontsize=8.5, color=INK, va="center")
    for i, r in enumerate(rows):
        d = float(r["extra_auth_delay_ms"])
        lab = f"{vals[i]:.0f}%"
        if d:
            lab += f"   (+{d:.0f} ms before a message can be trusted)"
        x = 106 if 85 < vals[i] <= 100 else vals[i] + 6
        ax.text(x, i, lab, va="center", fontsize=8.5, color=INK)
    ax.set_xlim(0, max(vals) * 1.55)
    ax.tick_params(axis="y", length=0)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)
    ax.set_xlabel("estimated channel load with 100 vehicles (%)", color=INK2)
    ax.set_title("Fixing the size problem: signing once per second helps a lot, "
                 "but adds 100 ms delay", loc="left")
    legend(ax, families=("Post-quantum", "Classical"))
    fig.savefig(os.path.join(FIG, "mitigation.png"))
    plt.close(fig)


def main():
    os.makedirs(FIG, exist_ok=True)
    sizes_chart()
    timing_chart("KEM", ["keygen", "encaps", "decaps"], "timing_kem.png",
                 "Key exchange speed: ML-KEM is as fast as or faster than ECDH")
    timing_chart("Signature", ["keygen", "sign", "verify"],
                 "timing_signatures.png",
                 "Signature speed: ML-DSA signs slower, verifies about as fast as ECDSA")
    v2x_message_chart()
    v2x_load_chart()
    if os.path.exists(os.path.join(RESULTS, "mitigation.csv")):
        mitigation_chart()
    summary_chart()
    print("Saved charts to results/figures/")


if __name__ == "__main__":
    main()
