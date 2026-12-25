"""
generate_visuals.py - Generates 3 publication-grade 300 DPI figures and a 720p split-screen
H.264 demo video from outputs/benchmark_summary.json.

Author: Aasutosh Verma (MIT License)
"""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import matplotlib.patches as patches
import numpy as np
from PIL import Image, ImageDraw, ImageFont

REPO_ROOT = Path(__file__).resolve().parent.parent
OUT_DIR = REPO_ROOT / "outputs"
SUMMARY_PATH = OUT_DIR / "benchmark_summary.json"

# Clean high-contrast engineering palette
C_NAIVE = "#D94848"
C_CRC   = "#E08E26"
C_OURS  = "#1A8754"
C_BLUE  = "#2563EB"
C_SLATE = "#1E293B"
C_MUTED = "#64748B"
C_BG    = "#FFFFFF"
C_GRID  = "#E2E8F0"


def _load_font(size: int, bold: bool = False) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    ]
    for p in candidates:
        if Path(p).exists():
            return ImageFont.truetype(p, size=size)
    return ImageFont.load_default()


def make_fig1(summary: dict) -> None:
    archs = summary["architectures"]
    cat_order = [
        ("clean_upgrade", "Clean\nUpgrade\n(n=100)"),
        ("mid_flash_power_loss", "Mid-Flash\nPower Loss\n(n=100)"),
        ("corrupted_payload", "Corrupted\nPayload\n(n=60)"),
        ("forged_attacker_fw", "Forged\nAttacker FW\n(n=60)"),
        ("signed_rollback_attack", "Signed\nRollback\n(n=60)"),
        ("crashing_new_fw", "Crashing\nNew FW\n(n=60)"),
        ("resumed_ota_plus_meta_cut", "Resumed OTA\n+ Meta Cut\n(n=60)"),
    ]

    naive_vals = [archs["single_slot_naive"]["categories"][k]["safe_pct"] for k, _ in cat_order]
    crc_vals   = [archs["dual_slot_crc_only"]["categories"][k]["safe_pct"] for k, _ in cat_order]
    ours_vals  = [archs["secure_c99_dual_slot"]["categories"][k]["safe_pct"] for k, _ in cat_order]

    fig, (ax1, ax2) = plt.subplots(
        2, 1, figsize=(13.0, 8.6), dpi=300,
        gridspec_kw={"height_ratios": [1.35, 1.0], "hspace": 0.42}
    )
    fig.patch.set_facecolor(C_BG)

    x = np.arange(len(cat_order))
    w = 0.25

    b1 = ax1.bar(x - w, naive_vals, width=w, color=C_NAIVE, label="Single-Slot Naive Updater", edgecolor="white", linewidth=0.7)
    b2 = ax1.bar(x,     crc_vals,   width=w, color=C_CRC,   label="Dual-Slot CRC-Only Bootloader", edgecolor="white", linewidth=0.7)
    b3 = ax1.bar(x + w, ours_vals,  width=w, color=C_OURS,  label="Heap-Free C99 Secure Dual-Slot (Ours)", edgecolor="white", linewidth=0.7)

    for bars in (b1, b2, b3):
        for bar in bars:
            h = bar.get_height()
            y_txt = h + 2.5 if h > 0 else 2.5
            ax1.text(
                bar.get_x() + bar.get_width() / 2.0, y_txt,
                f"{h:.0f}%", ha="center", va="bottom", fontsize=8.5, fontweight="bold", color=C_SLATE
            )

    ax1.set_xticks(x)
    ax1.set_xticklabels([lbl for _, lbl in cat_order], fontsize=9.5, color=C_SLATE)
    ax1.set_ylim(0, 118)
    ax1.set_ylabel("Safe Outcome Rate (%)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax1.set_title(
        "500-Campaign Adversarial & Fault-Injection FOTA Benchmark (seed=42): Safe Outcome by Category",
        fontsize=12.5, fontweight="bold", color=C_SLATE, pad=12
    )
    ax1.grid(axis="y", color=C_GRID, linestyle="--", linewidth=0.8)
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.legend(loc="upper center", bbox_to_anchor=(0.5, 1.02), ncol=3, frameon=False, fontsize=9.5)

    # Bottom panel: 4 aggregate KPIs
    kpi_labels = [
        "Overall Safe\nOutcome (500)",
        "Zero-Brick Device\nSurvival (500)",
        "Cryptographic & OTP\nAttack Block (120)",
        "Watchdog Auto-\nRollback (60)",
    ]
    def kpis(a: dict) -> list[float]:
        return [
            a["overall_safe_pct"],
            a["zero_brick_survival_pct"],
            a["attack_block_pct"],
            a["auto_rollback_pct"],
        ]

    xk = np.arange(len(kpi_labels))
    wk = 0.24
    k1 = ax2.bar(xk - wk, kpis(archs["single_slot_naive"]),    width=wk, color=C_NAIVE, edgecolor="white")
    k2 = ax2.bar(xk,      kpis(archs["dual_slot_crc_only"]),   width=wk, color=C_CRC,   edgecolor="white")
    k3 = ax2.bar(xk + wk, kpis(archs["secure_c99_dual_slot"]), width=wk, color=C_OURS,  edgecolor="white")

    for bars in (k1, k2, k3):
        for bar in bars:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2.0, h + 2.5,
                f"{h:.1f}%", ha="center", va="bottom", fontsize=9.0, fontweight="bold", color=C_SLATE
            )

    ax2.set_xticks(xk)
    ax2.set_xticklabels(kpi_labels, fontsize=9.8, color=C_SLATE)
    ax2.set_ylim(0, 118)
    ax2.set_ylabel("Score (%)", fontsize=10.5, fontweight="bold", color=C_SLATE)
    ax2.set_title("Aggregate Safety, Security, and Recovery KPIs Across All 500 Campaigns", fontsize=11.8, fontweight="bold", color=C_SLATE, pad=8)
    ax2.grid(axis="y", color=C_GRID, linestyle="--", linewidth=0.8)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)

    fig.subplots_adjust(left=0.07, right=0.98, top=0.92, bottom=0.08)
    fig.savefig(OUT_DIR / "fig1_fota_campaign_matrix.png", dpi=300)
    plt.close(fig)


def make_fig2() -> None:
    fig, axes = plt.subplots(4, 1, figsize=(13.2, 9.2), dpi=300, gridspec_kw={"hspace": 0.48})
    fig.patch.set_facecolor(C_BG)

    scenarios = [
        (
            "(a) Clean Upgrade: v1.0 -> v2.0 (Trial Boot + Confirm + OTP Advance)",
            [
                ("1. Steady State", "Slot A: v1.0 CONFIRMED\nSlot B: EMPTY", "Active: v1.0 | OTP: 1", "#E2E8F0", C_SLATE),
                ("2. Stream to Inactive", "Slot A: v1.0 CONFIRMED\nSlot B: DOWNLOADING", "Active: v1.0 | OTP: 1", "#DBEAFE", "#1D4ED8"),
                ("3. Crypto Verify OK", "SHA-256 + Ed25519 OK\nSlot B: PENDING_TEST (1)", "Active: v1.0 | OTP: 1", "#FEF3C7", "#B45309"),
                ("4. Trial Boot", "Reboot -> Slot B v2.0\nTrial Budget: 1 -> 0", "Active: v2.0* | OTP: 1", "#FEF3C7", "#B45309"),
                ("5. Confirm + OTP", "iot_boot_confirm()\nSlot B: CONFIRMED", "Active: v2.0 | OTP: 2", "#DCFCE7", C_OURS),
            ],
        ),
        (
            "(b) Mid-Flash Power Loss During Download (Torn Write Survival)",
            [
                ("1. Steady State", "Slot A: v1.0 CONFIRMED\nSlot B: EMPTY", "Active: v1.0 | OTP: 1", "#E2E8F0", C_SLATE),
                ("2. Writing Slot B", "Slot A: UNTOUCHED\nSlot B: 48% written...", "Active: v1.0 | OTP: 1", "#DBEAFE", "#1D4ED8"),
                ("3. POWER CUT!", "IOT_ERR_POWER_LOSS\nSlot B torn (0xFF tail)", "MCU Reset", "#FEE2E2", C_NAIVE),
                ("4. Bootloader Check", "META bank intact\nSlot B fails verify", "Fallback -> Slot A", "#FEF3C7", "#B45309"),
                ("5. Zero-Brick Recovery", "Slot A: v1.0 CONFIRMED\nDevice stays online", "Active: v1.0 | OTP: 1", "#DCFCE7", C_OURS),
            ],
        ),
        (
            "(c) Signed Rollback Attack: Replaying Legitimate v1.0 Against OTP = 2",
            [
                ("1. Steady State", "Slot B: v2.0 CONFIRMED\nOTP Floor = 2", "Active: v2.0 | OTP: 2", "#E2E8F0", C_SLATE),
                ("2. Attacker Pushes v1.0", "Valid vendor signature!\nsec_counter = 1", "Writing Slot A...", "#FEE2E2", C_NAIVE),
                ("3. OTP Policy Gate", "sec_counter (1) < OTP (2)\nIOT_ERR_ROLLBACK", "Blocked Pre-Boot", "#FEE2E2", C_NAIVE),
                ("4. Slot Marked Invalid", "Slot A: INVALID\nSlot B: CONFIRMED", "Active: v2.0 | OTP: 2", "#FEF3C7", "#B45309"),
                ("5. Attack Defeated", "Zero downgrade possible\nSlot B v2.0 intact", "Active: v2.0 | OTP: 2", "#DCFCE7", C_OURS),
            ],
        ),
        (
            "(d) Crashing Validly Signed v2.1: Watchdog Trial Auto-Rollback to v2.0",
            [
                ("1. Stage Valid v2.1", "Slot A: v2.1 PENDING_TEST\nSlot B: v2.0 CONFIRMED", "Trial Budget: 1 | OTP: 2", "#DBEAFE", "#1D4ED8"),
                ("2. Trial Boot v2.1", "Budget decremented 1 -> 0\nBefore jumping to v2.1", "Active: v2.1* | OTP: 2", "#FEF3C7", "#B45309"),
                ("3. Fault / Hang", "v2.1 crashes before\niot_boot_confirm()", "Watchdog Reset!", "#FEE2E2", C_NAIVE),
                ("4. Auto-Rollback", "Sees trial_boots_left == 0\nMarks Slot A INVALID", "Rollback -> Slot B", "#FEF3C7", "#B45309"),
                ("5. Self-Healed", "Slot B: v2.0 CONFIRMED\nOTP preserved at 2", "Active: v2.0 | OTP: 2", "#DCFCE7", C_OURS),
            ],
        ),
    ]

    fig.suptitle(
        "Dual-Slot A/B Bootloader State-Transition Lifecycle Across 4 Critical Field Scenarios",
        fontsize=13.5, fontweight="bold", color=C_SLATE, y=0.975
    )

    for ax, (title, steps) in zip(axes, scenarios):
        ax.set_xlim(0, 10.2)
        ax.set_ylim(0, 1.8)
        ax.axis("off")
        ax.text(0.0, 1.62, title, fontsize=10.6, fontweight="bold", color=C_SLATE, va="bottom")

        box_w = 1.78
        gap = 0.28
        for idx, (hdr, body, footer, bg, border) in enumerate(steps):
            x0 = 0.05 + idx * (box_w + gap)
            rect = patches.FancyBboxPatch(
                (x0, 0.12), box_w, 1.35,
                boxstyle="round,pad=0.04,rounding_size=0.08",
                facecolor=bg, edgecolor=border, linewidth=1.6
            )
            ax.add_patch(rect)
            ax.text(x0 + box_w / 2, 1.30, hdr, ha="center", va="center", fontsize=8.8, fontweight="bold", color=border)
            ax.text(x0 + box_w / 2, 0.80, body, ha="center", va="center", fontsize=8.0, color=C_SLATE, linespacing=1.25)
            ax.text(x0 + box_w / 2, 0.27, footer, ha="center", va="center", fontsize=7.6, fontweight="bold", color=C_MUTED)

            if idx < len(steps) - 1:
                ax.annotate(
                    "", xy=(x0 + box_w + gap - 0.03, 0.80), xytext=(x0 + box_w + 0.03, 0.80),
                    arrowprops=dict(arrowstyle="-|>", color=C_MUTED, lw=1.6, mutation_scale=12)
                )

    fig.subplots_adjust(left=0.02, right=0.98, top=0.93, bottom=0.03)
    fig.savefig(OUT_DIR / "fig2_dual_slot_lifecycle_timeline.png", dpi=300)
    plt.close(fig)


def make_fig3(summary: dict) -> None:
    fp = summary["c99_footprint"]
    lat = summary["c99_latency"]

    mod_items = sorted(fp["modules"].items(), key=lambda kv: kv[1]["text_bytes"], reverse=False)
    mod_names = [k for k, _ in mod_items]
    mod_bytes = [v["text_bytes"] for _, v in mod_items]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.2, 5.6), dpi=300, gridspec_kw={"width_ratios": [1.05, 1.15], "wspace": 0.28})
    fig.patch.set_facecolor(C_BG)

    # Left: Module .text footprint
    colors = [C_BLUE if "ed25519" in m or "sha" in m else C_OURS for m in mod_names]
    bars = ax1.barh(mod_names, mod_bytes, color=colors, height=0.62, edgecolor="white")
    max_b = max(mod_bytes)
    for bar, b in zip(bars, mod_bytes):
        ax1.text(b + max_b * 0.02, bar.get_y() + bar.get_height() / 2, f"{b:,} B", va="center", ha="left", fontsize=9.2, fontweight="bold", color=C_SLATE)

    ax1.set_xlim(0, max_b * 1.25)
    ax1.set_xlabel("Compiled Flash Code Size (.text bytes, gcc -O3 -std=c99)", fontsize=9.8, fontweight="bold", color=C_SLATE)
    ax1.set_title("C99 Bootloader Flash Footprint by Module", fontsize=11.5, fontweight="bold", color=C_SLATE, pad=10)
    ax1.grid(axis="x", color=C_GRID, linestyle="--", linewidth=0.8)
    ax1.set_axisbelow(True)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)

    ram = fp["static_ram_bytes"]
    badge_txt = (
        f"Total .text: {fp['total_text_bytes']:,} B ({fp['total_text_kib']:.2f} KiB)\n"
        f".data / .bss: {fp['total_data_bytes']} B / {fp['total_bss_bytes']} B\n"
        f"Control RAM: {ram['boot_plus_ota_control_ram']} B (ctx {ram['iot_boot_ctx_t']} B + rx {ram['iot_ota_rx_t']} B)\n"
        f"Heap symbols (nm -u): {fp['heap_symbols_count']} (strict zero-heap)"
    )
    ax1.text(
        0.97, 0.06, badge_txt, transform=ax1.transAxes,
        ha="right", va="bottom", fontsize=8.4, color=C_SLATE,
        bbox=dict(boxstyle="round,pad=0.45", facecolor="#F8FAFC", edgecolor=C_OURS, linewidth=1.2)
    )

    # Right: Latency percentiles (p50, mean, p99) for SHA-256 (32 KiB), Ed25519, Full Verify
    stages = [
        ("SHA-256\n(32 KiB)", lat["sha256_32kib"]),
        ("Ed25519\nVerify", lat["ed25519_verify"]),
        ("Full Slot Verify\n(CRC+OTP+SHA+Ed)", lat["full_slot_verify"]),
    ]
    xs = np.arange(len(stages))
    w = 0.25
    p50s  = [s[1]["p50_us"] for s in stages]
    means = [s[1]["mean_us"] for s in stages]
    p99s  = [s[1]["p99_us"] for s in stages]

    r1 = ax2.bar(xs - w, p50s,  width=w, color=C_OURS, label="p50 (median)", edgecolor="white")
    r2 = ax2.bar(xs,     means, width=w, color=C_BLUE, label="mean", edgecolor="white")
    r3 = ax2.bar(xs + w, p99s,  width=w, color=C_CRC,  label="p99", edgecolor="white")

    max_us = max(p99s)
    for bars_g in (r1, r2, r3):
        for bar in bars_g:
            h = bar.get_height()
            ax2.text(
                bar.get_x() + bar.get_width() / 2, h + max_us * 0.02,
                f"{h:,.0f}", ha="center", va="bottom", fontsize=8.2, fontweight="bold", color=C_SLATE
            )

    ax2.set_xticks(xs)
    ax2.set_xticklabels([s[0] for s in stages], fontsize=9.5, color=C_SLATE)
    ax2.set_ylim(0, max_us * 1.24)
    ax2.set_ylabel("Latency (microseconds, host x86_64)", fontsize=9.8, fontweight="bold", color=C_SLATE)
    ax2.set_title("Live C99 Verification Latency (32 KiB Payload, n=1,000)", fontsize=11.5, fontweight="bold", color=C_SLATE, pad=10)
    ax2.grid(axis="y", color=C_GRID, linestyle="--", linewidth=0.8)
    ax2.set_axisbelow(True)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.legend(loc="upper left", frameon=True, facecolor="white", edgecolor=C_GRID, fontsize=9.0)

    fig.subplots_adjust(left=0.11, right=0.98, top=0.89, bottom=0.14)
    fig.savefig(OUT_DIR / "fig3_crypto_footprint_and_latency.png", dpi=300)
    plt.close(fig)


def make_demo_video(summary: dict) -> None:
    W, H = 1280, 720
    FPS = 25
    TOTAL_FRAMES = 375  # 15.0 seconds (cases 1-3 x 90 frames = 3.6 s, case 4 = 105 frames = 4.2 s)
    mp4_path = OUT_DIR / "iot_secure_fota_demo.mp4"

    f_title = _load_font(23, bold=True)
    f_sub   = _load_font(15, bold=False)
    f_hdr   = _load_font(18, bold=True)
    f_med   = _load_font(15, bold=True)
    f_body  = _load_font(14, bold=False)
    f_big   = _load_font(20, bold=True)
    f_small = _load_font(13, bold=False)

    cmd = [
        "ffmpeg", "-y",
        "-f", "rawvideo",
        "-vcodec", "rawvideo",
        "-s", f"{W}x{H}",
        "-pix_fmt", "rgb24",
        "-r", str(FPS),
        "-i", "-",
        "-c:v", "libx264",
        "-profile:v", "main",
        "-level:v", "3.1",
        "-pix_fmt", "yuv420p",
        "-crf", "23",
        "-preset", "medium",
        "-movflags", "+faststart",
        str(mp4_path),
    ]
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    assert proc.stdin is not None

    BG       = (15, 23, 42)
    CARD_BG  = (30, 41, 59)
    CARD_HDR = (51, 65, 85)
    WHITE    = (248, 250, 252)
    MUTED    = (148, 163, 184)
    RED      = (239, 68, 68)
    RED_DARK = (127, 29, 29)
    GREEN    = (34, 197, 94)
    GRN_DARK = (20, 83, 45)
    AMBER    = (245, 158, 11)
    AMB_DARK = (120, 53, 15)
    BLUE     = (59, 130, 246)
    BORDER   = (71, 85, 105)

    # Each case is an independent benchmark run on a freshly provisioned device,
    # so the banner states the case number and the firmware the fresh device starts on.
    phases = [
        ("CASE 1/4 (Independent Test, v1.0)", "MID-FLASH POWER CUT (52% WRITTEN)", "Fresh device starts on v1.0"),
        ("CASE 2/4 (Independent Test, v2.0)", "FORGED ATTACKER FIRMWARE (v9.0)", "Fresh device starts on v2.0"),
        ("CASE 3/4 (Independent Test, v2.0)", "SIGNED ROLLBACK ATTACK (v1.0 REPLAY)", "Fresh device starts on v2.0"),
        ("CASE 4/4 (Independent Test, v2.0)", "CRASHING v2.1 -> WATCHDOG AUTO-ROLLBACK", "Fresh device starts on v2.0"),
    ]

    for frame_idx in range(TOTAL_FRAMES):
        # Cases 1-3 run 90 frames each; case 4 gets 15 extra frames so the final
        # clean v2.2 download / verify / confirm sequence and its confirmed hold read clearly.
        if frame_idx < 270:
            p_idx = frame_idx // 90
            local = (frame_idx % 90) / 89.0  # 0.0 .. 1.0 within case
        else:
            p_idx = 3
            local = (frame_idx - 270) / 104.0  # 0.0 .. 1.0 within case 4
        t_sec = frame_idx / FPS

        img = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(img)

        # Header bar
        d.rectangle([0, 0, W, 74], fill=(20, 30, 52))
        d.line([0, 74, W, 74], fill=BORDER, width=2)
        d.text((24, 12), "Heap-Free C99 Secure Dual-Slot FOTA Bootloader", font=f_title, fill=WHITE)
        d.text((24, 44), f"{phases[p_idx][0]}   |   {phases[p_idx][1]}   |   {phases[p_idx][2]}", font=f_sub, fill=AMBER)
        d.text((W - 140, 18), f"t = {t_sec:4.1f} s", font=f_hdr, fill=WHITE)

        # Global progress bar
        d.rectangle([W - 310, 48, W - 24, 60], fill=CARD_HDR, outline=BORDER)
        prog_w = int((286) * (frame_idx + 1) / TOTAL_FRAMES)
        d.rectangle([W - 310, 48, W - 310 + prog_w, 60], fill=BLUE)

        # Left & Right panel containers
        LX0, LX1 = 24, 626
        RX0, RX1 = 654, 1256
        PY0, PY1 = 88, 646
        d.rounded_rectangle([LX0, PY0, LX1, PY1], radius=12, fill=CARD_BG, outline=BORDER, width=2)
        d.rounded_rectangle([RX0, PY0, RX1, PY1], radius=12, fill=CARD_BG, outline=BORDER, width=2)

        # Panel headers
        d.rounded_rectangle([LX0, PY0, LX1, PY0 + 46], radius=12, fill=(95, 28, 36))
        d.text((LX0 + 18, PY0 + 12), "SINGLE-SLOT NAIVE UPDATER (BASELINE)", font=f_hdr, fill=WHITE)

        d.rounded_rectangle([RX0, PY0, RX1, PY0 + 46], radius=12, fill=(18, 82, 54))
        d.text((RX0 + 18, PY0 + 12), "C99 SECURE DUAL-SLOT BOOTLOADER (OURS)", font=f_hdr, fill=WHITE)

        # Helper to draw a flash slot card
        def draw_slot(x0: int, y0: int, w: int, h: int, title: str, state: str, ver: str, fill_pct: float, bar_col, border_col, bg_col=(20, 30, 48)):
            d.rounded_rectangle([x0, y0, x0 + w, y0 + h], radius=8, fill=bg_col, outline=border_col, width=2)
            d.text((x0 + 14, y0 + 10), title, font=f_med, fill=WHITE)
            d.text((x0 + w - 180, y0 + 10), state, font=f_med, fill=border_col)
            d.text((x0 + 14, y0 + 36), ver, font=f_body, fill=MUTED)
            # Progress bar
            bx0, by0, bx1, by1 = x0 + 14, y0 + 64, x0 + w - 14, y0 + 82
            d.rectangle([bx0, by0, bx1, by1], fill=(15, 23, 42), outline=BORDER)
            bw = int((bx1 - bx0) * max(0.0, min(1.0, fill_pct)))
            if bw > 0:
                d.rectangle([bx0, by0, bx0 + bw, by1], fill=bar_col)

        # Compute phase-specific visuals
        if p_idx == 0:
            # TEST 1: Mid-flash power cut at local=0.45
            if local < 0.45:
                pct = local / 0.45 * 0.52
                l_state, l_ver, l_col = "OVERWRITING...", f"Flashing v2.0 over v1.0 ({int(pct*100)}%)", AMBER
                l_banner, l_bcol, l_bbg = "WRITING ACTIVE SLOT IN PLACE...", AMBER, AMB_DARK
                r_b_state, r_b_ver, r_b_col = "DOWNLOADING", f"Streaming v2.0 to Slot B ({int(pct*100)}%)", BLUE
                r_banner, r_bcol, r_bbg = "SLOT A (v1.0) UNTOUCHED DURING WRITE", BLUE, (23, 37, 84)
            else:
                pct = 0.52
                l_state, l_ver, l_col = "CORRUPTED", "Torn flash at 52% — NO BOOTABLE IMAGE", RED
                l_banner, l_bcol, l_bbg = "POWER CUT -> DEVICE BRICKED (DEAD)", RED, RED_DARK
                r_b_state, r_b_ver, r_b_col = "INVALID (TORN)", "Torn write rejected on reboot", RED
                r_banner, r_bcol, r_bbg = "POWER CUT SURVIVED -> BOOTED SLOT A v1.0", GREEN, GRN_DARK

            draw_slot(LX0 + 20, PY0 + 70, 562, 100, "SINGLE ACTIVE SLOT (64 KiB)", l_state, l_ver, pct, l_col, l_col)
            d.rounded_rectangle([LX0 + 20, PY0 + 190, LX1 - 20, PY0 + 290], radius=8, fill=(20, 30, 48), outline=BORDER)
            d.text((LX0 + 36, PY0 + 205), "No backup slot. No atomic metadata.", font=f_body, fill=MUTED)
            d.text((LX0 + 36, PY0 + 232), "Device Status: " + ("FLASHING..." if local < 0.45 else "OFFLINE / BRICKED — FIELD TRUCK ROLL"), font=f_med, fill=l_col)
            d.text((LX0 + 36, PY0 + 260), "Bench Result: 0 / 100 mid-flash power cuts survived", font=f_small, fill=MUTED)

            draw_slot(RX0 + 20, PY0 + 70, 562, 96, "SLOT A (64 KiB)", "CONFIRMED", "Firmware v1.0  |  SHA-256 + Ed25519 OK", 1.0, GREEN, GREEN)
            draw_slot(RX0 + 20, PY0 + 182, 562, 96, "SLOT B (64 KiB)", r_b_state, r_b_ver, pct, r_b_col, r_b_col)
            d.text((RX0 + 24, PY0 + 294), "Dual-Bank META_0/META_1: Intact   |   OTP Counter: 1", font=f_body, fill=WHITE)

        elif p_idx == 1:
            # TEST 2: Forged attacker firmware
            pct = min(1.0, local / 0.45)
            if local < 0.50:
                l_state, l_ver, l_col = "FLASHING v9.0", f"Receiving untrusted v9.0 ({int(pct*100)}%)", AMBER
                l_banner, l_bcol, l_bbg = "NO SIGNATURE CHECK — ACCEPTING IMAGE", AMBER, AMB_DARK
                r_b_state, r_b_ver, r_b_col = "DOWNLOADING", f"Receiving candidate v9.0 ({int(pct*100)}%)", BLUE
                r_banner, r_bcol, r_bbg = "VERIFYING SHA-256 + Ed25519 SIGNATURE...", BLUE, (23, 37, 84)
            else:
                l_state, l_ver, l_col = "COMPROMISED", "Running attacker firmware v9.0!", RED
                l_banner, l_bcol, l_bbg = "COMPROMISED — ATTACKER CODE EXECUTING", RED, RED_DARK
                r_b_state, r_b_ver, r_b_col = "REJECTED", "IOT_ERR_BAD_SIG (Ed25519 verify failed)", RED
                r_banner, r_bcol, r_bbg = "FORGED FIRMWARE BLOCKED -> SLOT A v2.0 SAFE", GREEN, GRN_DARK

            draw_slot(LX0 + 20, PY0 + 70, 562, 100, "SINGLE ACTIVE SLOT (64 KiB)", l_state, l_ver, pct, l_col, l_col)
            d.rounded_rectangle([LX0 + 20, PY0 + 190, LX1 - 20, PY0 + 290], radius=8, fill=(20, 30, 48), outline=BORDER)
            d.text((LX0 + 36, PY0 + 205), "No Ed25519 signature check (CRC-only accepts this).", font=f_body, fill=MUTED)
            d.text((LX0 + 36, PY0 + 232), "Device Status: " + ("RECEIVING..." if local < 0.50 else "HIJACKED BY ATTACKER"), font=f_med, fill=l_col)
            d.text((LX0 + 36, PY0 + 260), "Bench Result: 0 / 60 forged images blocked", font=f_small, fill=MUTED)

            draw_slot(RX0 + 20, PY0 + 70, 562, 96, "SLOT A (64 KiB)", "CONFIRMED", "Firmware v2.0  |  Pinned Root Ed25519 Key", 1.0, GREEN, GREEN)
            draw_slot(RX0 + 20, PY0 + 182, 562, 96, "SLOT B (64 KiB)", r_b_state, r_b_ver, pct, r_b_col, r_b_col)
            d.text((RX0 + 24, PY0 + 294), "Ed25519 Constant-Time Verify: 2.50 ms   |   OTP Counter: 2", font=f_body, fill=WHITE)

        elif p_idx == 2:
            # TEST 3: Signed rollback attack
            pct = min(1.0, local / 0.45)
            if local < 0.50:
                l_state, l_ver, l_col = "DOWNGRADING", f"Flashing old v1.0 ({int(pct*100)}%)", AMBER
                l_banner, l_bcol, l_bbg = "NO ANTI-ROLLBACK FLOOR — DOWNGRADING", AMBER, AMB_DARK
                r_b_state, r_b_ver, r_b_col = "DOWNLOADING", f"Valid vendor sig, sec_counter=1 ({int(pct*100)}%)", BLUE
                r_banner, r_bcol, r_bbg = "CHECKING sec_counter (1) vs OTP FLOOR (2)...", BLUE, (23, 37, 84)
            else:
                l_state, l_ver, l_col = "DOWNGRADED", "Running vulnerable v1.0 (CVE re-opened!)", RED
                l_banner, l_bcol, l_bbg = "COMPROMISED — DOWNGRADE ATTACK SUCCEEDED", RED, RED_DARK
                r_b_state, r_b_ver, r_b_col = "BLOCKED (OTP)", "IOT_ERR_ROLLBACK: sec_counter 1 < OTP 2", RED
                r_banner, r_bcol, r_bbg = "SIGNED ROLLBACK BLOCKED -> SLOT A v2.0 SAFE", GREEN, GRN_DARK

            draw_slot(LX0 + 20, PY0 + 70, 562, 100, "SINGLE ACTIVE SLOT (64 KiB)", l_state, l_ver, pct, l_col, l_col)
            d.rounded_rectangle([LX0 + 20, PY0 + 190, LX1 - 20, PY0 + 290], radius=8, fill=(20, 30, 48), outline=BORDER)
            d.text((LX0 + 36, PY0 + 205), "Even valid vendor signatures can be replayed without OTP.", font=f_body, fill=MUTED)
            d.text((LX0 + 36, PY0 + 232), "Device Status: " + ("FLASHING..." if local < 0.50 else "DOWNGRADED TO VULNERABLE v1.0"), font=f_med, fill=l_col)
            d.text((LX0 + 36, PY0 + 260), "Bench Result: 0 / 60 signed rollback attacks blocked", font=f_small, fill=MUTED)

            draw_slot(RX0 + 20, PY0 + 70, 562, 96, "SLOT A (64 KiB)", "CONFIRMED", "Firmware v2.0  |  sec_counter = 2", 1.0, GREEN, GREEN)
            draw_slot(RX0 + 20, PY0 + 182, 562, 96, "SLOT B (64 KiB)", r_b_state, r_b_ver, pct, r_b_col, r_b_col)
            d.text((RX0 + 24, PY0 + 294), "Monotonic OTP / eFuse Anti-Rollback Floor: 2 (Write-Once)", font=f_body, fill=WHITE)

        else:
            # TEST 4: Crashing v2.1 -> watchdog auto-rollback -> smooth clean v2.2 update
            # Timeline inside the 4.2 s case: trial hang (0-1.4 s), watchdog rollback
            # (1.4-2.4 s), then a ~1.8 s v2.2 download / verify / trial / confirm sequence
            # that ends on a ~0.6 s confirmed hold.
            r_b_fill = 1.0
            if local < 0.33:
                l_state, l_ver, l_col = "BOOTING v2.1", "v2.1 overwrote v2.0 -> hangs on boot!", RED
                l_banner, l_bcol, l_bbg = "BOOT-LOOP BRICK — NO WATCHDOG ROLLBACK", RED, RED_DARK
                r_a_state, r_a_ver, r_a_col = "CONFIRMED", "Slot A: v2.0 (safe fallback)", GREEN
                r_b_state, r_b_ver, r_b_col = "PENDING_TEST", "Trial boot v2.1 (budget 1->0) -> HANGS!", AMBER
                r_banner, r_bcol, r_bbg = "TRIAL v2.1 CRASHED BEFORE iot_boot_confirm()", AMBER, AMB_DARK
                otp_txt = "2"
            elif local < 0.56:
                l_state, l_ver, l_col = "BOOT-LOOPING", "Stuck in crash loop forever (DEAD)", RED
                l_banner, l_bcol, l_bbg = "BOOT-LOOP BRICK — REQUIRES PHYSICAL REFLASH", RED, RED_DARK
                r_a_state, r_a_ver, r_a_col = "ACTIVE (SAFE)", "Auto-rolled back to Slot A v2.0!", GREEN
                r_b_state, r_b_ver, r_b_col = "INVALID", "Watchdog saw trial_boots_left == 0", RED
                r_banner, r_bcol, r_bbg = "WATCHDOG AUTO-ROLLBACK TO v2.0 SUCCEEDED!", GREEN, GRN_DARK
                otp_txt = "2 (preserved)"
            else:
                u = (local - 0.56) / (1.0 - 0.56)  # 0..1 across the ~1.8 s clean update
                l_state, l_ver, l_col = "BRICKED", "Still dead in crash loop", RED
                l_banner, l_bcol, l_bbg = "NAIVE: 280 / 500 BRICKED | 0% ATTACKS BLOCKED", RED, RED_DARK
                r_a_state, r_a_ver, r_a_col = "ACTIVE (SAFE)", "Slot A: v2.0 running while Slot B updates", GREEN
                if u < 0.48:
                    r_b_fill = u / 0.48
                    r_b_state, r_b_ver, r_b_col = "DOWNLOADING", f"Streaming clean v2.2 to Slot B ({int(r_b_fill*100)}%)", BLUE
                    r_banner, r_bcol, r_bbg = "CLEAN v2.2 DOWNLOADING TO SLOT B (v2.0 STILL RUNNING)", BLUE, (23, 37, 84)
                    otp_txt = "2 (preserved)"
                elif u < 0.64:
                    r_b_state, r_b_ver, r_b_col = "VERIFYING", "v2.2 written: checking SHA-256 + Ed25519 signature", AMBER
                    r_banner, r_bcol, r_bbg = "VERIFYING v2.2: SHA-256 + Ed25519 SIGNATURE...", AMBER, AMB_DARK
                    otp_txt = "2 (preserved)"
                elif u < 0.76:
                    r_b_state, r_b_ver, r_b_col = "PENDING_TEST", "Trial boot v2.2 OK -> calling iot_boot_confirm()", AMBER
                    r_a_state, r_a_ver, r_a_col = "CONFIRMED", "Slot A: v2.0 (fallback until v2.2 confirms)", GREEN
                    r_banner, r_bcol, r_bbg = "v2.2 TRIAL BOOT PASSED -> CONFIRMING...", AMBER, AMB_DARK
                    otp_txt = "2 (preserved)"
                else:
                    r_a_state, r_a_ver, r_a_col = "PREVIOUS v2.0", "Slot A: v2.0 standby", MUTED
                    r_b_state, r_b_ver, r_b_col = "CONFIRMED", "Clean v2.2 verified & confirmed!", GREEN
                    r_banner, r_bcol, r_bbg = "v2.2 CONFIRMED! 0/500 BRICKS | 100% BLOCKED", GREEN, GRN_DARK
                    otp_txt = "3 (advanced)"

            draw_slot(LX0 + 20, PY0 + 70, 562, 100, "SINGLE ACTIVE SLOT (64 KiB)", l_state, l_ver, 1.0, l_col, l_col)
            d.rounded_rectangle([LX0 + 20, PY0 + 190, LX1 - 20, PY0 + 290], radius=8, fill=(20, 30, 48), outline=BORDER)
            d.text((LX0 + 36, PY0 + 205), "No trial boot budget. No automatic watchdog recovery.", font=f_body, fill=MUTED)
            d.text((LX0 + 36, PY0 + 232), "Device Status: INFINITE CRASH LOOP (BRICKED)", font=f_med, fill=RED)
            d.text((LX0 + 36, PY0 + 260), "Bench Result: 0 / 60 crashing updates recovered", font=f_small, fill=MUTED)

            draw_slot(RX0 + 20, PY0 + 70, 562, 96, "SLOT A (64 KiB)", r_a_state, r_a_ver, 1.0, r_a_col, r_a_col)
            draw_slot(RX0 + 20, PY0 + 182, 562, 96, "SLOT B (64 KiB)", r_b_state, r_b_ver, r_b_fill, r_b_col, r_b_col)
            d.text((RX0 + 24, PY0 + 294), f"Watchdog Trial FSM Active   |   OTP Counter: {otp_txt}", font=f_body, fill=WHITE)

        # Result banners inside each panel
        d.rounded_rectangle([LX0 + 20, PY0 + 340, LX1 - 20, PY0 + 408], radius=10, fill=l_bbg, outline=l_bcol, width=2)
        d.text((LX0 + 38, PY0 + 362), l_banner, font=f_med, fill=WHITE)

        d.rounded_rectangle([RX0 + 20, PY0 + 340, RX1 - 20, PY0 + 408], radius=10, fill=r_bbg, outline=r_bcol, width=2)
        d.text((RX0 + 38, PY0 + 362), r_banner, font=f_med, fill=WHITE)

        # Bottom metrics inside each panel
        d.rounded_rectangle([LX0 + 20, PY0 + 430, LX1 - 20, PY1 - 18], radius=8, fill=(20, 30, 48), outline=BORDER)
        d.text((LX0 + 36, PY0 + 444), "500-Campaign Benchmark (Single-Slot Naive)", font=f_med, fill=RED)
        d.text((LX0 + 36, PY0 + 472), "Safe: 100 / 500 (20.0%)   |   Bricked: 280 / 500 (56.0%)", font=f_body, fill=WHITE)
        d.text((LX0 + 36, PY0 + 498), "Attacks Blocked: 0 / 120 (0.0%)   |   Auto-Rollback: 0 / 60", font=f_body, fill=MUTED)

        d.rounded_rectangle([RX0 + 20, PY0 + 430, RX1 - 20, PY1 - 18], radius=8, fill=(20, 30, 48), outline=BORDER)
        d.text((RX0 + 36, PY0 + 444), "500-Campaign Benchmark (C99 Secure Dual-Slot)", font=f_med, fill=GREEN)
        d.text((RX0 + 36, PY0 + 472), "Safe: 500 / 500 (100.0%)   |   Bricked: 0 / 500 (0.0%)", font=f_body, fill=WHITE)
        d.text((RX0 + 36, PY0 + 498), "Attacks Blocked: 120 / 120 (100%)   |   Auto-Rollback: 60 / 60", font=f_body, fill=MUTED)

        # Footer strip
        d.rectangle([0, 660, W, H], fill=(20, 30, 52))
        d.line([0, 660, W, 660], fill=BORDER, width=2)
        d.text(
            (24, 678),
            "Pure C99 (-O3 -std=c99)  |  0 Heap Symbols  |  27.93 KiB .text  |  SHA-256 + Ed25519 Verify: 2.63 ms p50  |  Aasutosh Verma (MIT)",
            font=f_body, fill=MUTED
        )

        proc.stdin.write(img.tobytes())

    proc.stdin.close()
    stderr_out = proc.stderr.read().decode("utf-8", errors="replace") if proc.stderr else ""
    rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"ffmpeg failed ({rc}): {stderr_out}")


def main() -> None:
    summary = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    make_fig1(summary)
    make_fig2()
    make_fig3(summary)
    make_demo_video(summary)
    print("Generated all 3 figures (300 DPI) and 720p demo video successfully.")


if __name__ == "__main__":
    main()
