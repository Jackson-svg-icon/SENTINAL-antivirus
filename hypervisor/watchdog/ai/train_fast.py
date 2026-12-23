#!/usr/bin/env python3
"""Train the spliced two-branch Dom1 watchdog model and export integer C weights.

Architecture (2,723 parameters, exactly the layers specified for Dom1):
  Branch A "Hardware Trap Expert" (662 params):
      [npf_read_faults, npf_write_faults, lstar_msr_writes, dma_faults]
      4 -> 28 (Q20, folded normalization) -> ReLU -> 18 (Q12) -> ReLU
  Branch B "OS & Microsoft Telemetry Expert" (1,100 params):
      [device_class_mismatch, alert_burst_rate_us, tamper_flag_count,
       entity_anomaly_score, mitre_tactic_flags, severity_grade_score]
      6 -> 40 (Q20, folded normalization) -> ReLU -> 20 (Q12) -> ReLU
  Fusion head (961 params):
      concat(A, B) = 38 -> 24 (Q12) -> ReLU -> 1 logit (Q12)

Training data (built by build_dataset.py, 100,000 rows, balanced 50,000/50,000):
  75,000 real-telemetry rows = 64,132 pinned Microsoft GUIDE adapter rows
  (26,632 TP + 37,500 BP/FP) + 10,868 pinned Microsoft BIG 2015 PE telemetry
  rows (all malicious) blended with 25,000 Ring -1 hardware trap windows
  bootstrapped from one real QEMU TCG USB capture (36 records).

Training: float32, batch_size=2048, AdamW + cosine annealing LR, class-balanced
focal/BCE loss on Quadro P600 when CUDA is available.  Decision threshold is
calibrated on the held-out validation split (max accuracy subject to FPR <0.5%
on both all benign rows and real GUIDE benign rows) and exported as an integer
Q12 logit.  Real GUIDE, BIG 2015, and QEMU trap-window metrics are reported
separately; the >=95% real held-out accuracy target is NOT assumed and is
reported honestly as met or unmet from the actual test split.

Export format matches hypervisor/watchdog/ai/watchdog_ai.c bit-for-bit:
  * first layers: Q20 weights/bias with train-split normalization folded in
    (z = (x - mean) / std  =>  W = w / std, B = b - sum(w * mean / std))
  * deeper layers: Q12 weights/bias, int64 accumulation, single round of the
    sum (round half away from zero) before adding bias
  * sigmoid: 257-entry Q12 LUT over logit in [-8, 8] in 1/16 steps

Outputs:
  watchdog_weights.h    real trained weights + LUT + calibrated threshold
  test_vectors.txt      exact integer reference vectors for the C parity test
  training-report.json  metrics, calibration, quantization, environment, limits
"""

import argparse
import hashlib
import json
import os
import platform
import time

import numpy as np

Q1 = 20                 # first-layer fractional bits (folded normalization)
Q = 12                  # deeper-layer / logit / score fractional bits
SCALE = 1 << Q
LUT_N = 257             # sigmoid over [-8, 8] in 1/16 steps
LUT_LO = -8.0
LUT_HI = 8.0

BRANCH_A_IN = 4
BRANCH_A_HIDDEN = 28
BRANCH_A_OUT = 18
BRANCH_B_IN = 6
BRANCH_B_HIDDEN = 40
BRANCH_B_OUT = 20
FUSION_IN = BRANCH_A_OUT + BRANCH_B_OUT
FUSION_HIDDEN = 24
PARAMS_A = BRANCH_A_IN * BRANCH_A_HIDDEN + BRANCH_A_HIDDEN + BRANCH_A_HIDDEN * BRANCH_A_OUT + BRANCH_A_OUT
PARAMS_B = BRANCH_B_IN * BRANCH_B_HIDDEN + BRANCH_B_HIDDEN + BRANCH_B_HIDDEN * BRANCH_B_OUT + BRANCH_B_OUT
PARAMS_F = FUSION_IN * FUSION_HIDDEN + FUSION_HIDDEN + FUSION_HIDDEN + 1
PARAMS = PARAMS_A + PARAMS_B + PARAMS_F
assert (PARAMS_A, PARAMS_B, PARAMS_F, PARAMS) == (662, 1100, 961, 2723), (PARAMS_A, PARAMS_B, PARAMS_F, PARAMS)

FEATURE_NAMES = [
    "npf_read_faults", "npf_write_faults", "lstar_msr_writes", "dma_faults",
    "device_class_mismatch", "alert_burst_rate_us", "tamper_flag_count",
    "entity_anomaly_score", "mitre_tactic_flags", "severity_grade_score",
]
LIVE_FULL_TRACE_VECTOR = [2, 3, 1, 4, 4, 16384, 5, 1000, 255, 840]
TARGET_ACC = 0.95
TARGET_FPR = 0.005
SOURCE_NAMES = {
    0: "microsoft_guide",
    1: "qemu_trap_windows",
    2: "microsoft_big_2015",
}


# --------------------------------------------------------------------------
# Integer reference (bit-identical to watchdog_ai.c)
# --------------------------------------------------------------------------
def qround(v):
    """Deterministic round-half-away-from-zero for scalars/arrays."""
    v = np.asarray(v, dtype=np.float64)
    out = np.where(v >= 0.0, np.floor(v + 0.5), -np.floor(-v + 0.5))
    return out.astype(np.int64)


def build_sigmoid_lut():
    xs = np.linspace(LUT_LO, LUT_HI, LUT_N, dtype=np.float64)
    sig = 1.0 / (1.0 + np.exp(-xs))
    return qround(sig * SCALE)


def rshift_round_arr(v, shift=Q):
    """Round-half-away-from-zero arithmetic right shift (matches ai_rshift_round)."""
    v = np.asarray(v, dtype=np.int64)
    half = np.int64(1) << (shift - 1)
    pos = (v + half) >> shift
    neg = -(((-v) + half) >> shift)
    return np.where(v >= 0, pos, neg)


def quantized_logits(X_int, W):
    """Exact integer reference for watchdog_ai_logit_q12()."""
    X = np.asarray(X_int, dtype=np.int64)
    xa = X[:, 0:BRANCH_A_IN]
    xb = X[:, BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN]

    a1 = xa @ W["a1_w_q20"].T + W["a1_b_q20"]
    if np.abs(a1).max() >= (1 << 62):
        raise OverflowError("branch A first-layer accumulator would overflow int64")
    ha1 = np.where(a1 <= 0, 0, (a1 + (1 << (Q1 - Q - 1))) >> (Q1 - Q))
    a2_acc = ha1 @ W["a2_w_q12"].T
    if np.abs(a2_acc).max() >= (1 << 62):
        raise OverflowError("branch A second-layer accumulator would overflow int64")
    ha2 = np.maximum(rshift_round_arr(a2_acc, Q) + W["a2_b_q12"], 0)

    b1 = xb @ W["b1_w_q20"].T + W["b1_b_q20"]
    if np.abs(b1).max() >= (1 << 62):
        raise OverflowError("branch B first-layer accumulator would overflow int64")
    hb1 = np.where(b1 <= 0, 0, (b1 + (1 << (Q1 - Q - 1))) >> (Q1 - Q))
    b2_acc = hb1 @ W["b2_w_q12"].T
    if np.abs(b2_acc).max() >= (1 << 62):
        raise OverflowError("branch B second-layer accumulator would overflow int64")
    hb2 = np.maximum(rshift_round_arr(b2_acc, Q) + W["b2_b_q12"], 0)

    hf = np.concatenate([ha2, hb2], axis=1)
    f1_acc = hf @ W["f1_w_q12"].T
    if np.abs(f1_acc).max() >= (1 << 62):
        raise OverflowError("fusion hidden accumulator would overflow int64")
    hf1 = np.maximum(rshift_round_arr(f1_acc, Q) + W["f1_b_q12"], 0)
    out_acc = hf1 @ W["f2_w_q12"]
    if np.abs(out_acc).max() >= (1 << 62):
        raise OverflowError("fusion output accumulator would overflow int64")
    logit = rshift_round_arr(out_acc, Q) + np.int64(W["f2_b_q12"])
    return np.clip(logit, -0x80000000, 0x7FFFFFFF).astype(np.int64)


def quantized_scores(logit, lut):
    """Exact integer reference for watchdog_ai_score()."""
    lim = 8 * SCALE
    u = np.clip(np.asarray(logit, dtype=np.int64), -lim, lim) + lim
    idx = u >> 8
    t = u & 0xFF
    nxt = np.minimum(idx + 1, LUT_N - 1)
    p = lut[idx] + (((lut[nxt] - lut[idx]) * t) >> 8)
    score = (p * 1000 + 2048) >> 12
    return np.clip(score, 0, 1000).astype(np.int64)


# --------------------------------------------------------------------------
# Metrics / calibration
# --------------------------------------------------------------------------
def metrics(y, pred):
    y = np.asarray(y, dtype=np.int64)
    pred = np.asarray(pred, dtype=np.int64)
    tp = int(((pred == 1) & (y == 1)).sum())
    tn = int(((pred == 0) & (y == 0)).sum())
    fp = int(((pred == 1) & (y == 0)).sum())
    fn = int(((pred == 0) & (y == 1)).sum())
    n = len(y)
    acc = (tp + tn) / max(n, 1)
    prec = tp / max(tp + fp, 1)
    rec = tp / max(tp + fn, 1)
    f1 = 2 * prec * rec / max(prec + rec, 1e-12)
    fpr = fp / max(fp + tn, 1)
    fnr = fn / max(fn + tp, 1)
    return {
        "rows": int(n),
        "accuracy": round(acc, 6),
        "precision": round(prec, 6),
        "recall": round(rec, 6),
        "f1": round(f1, 6),
        "fpr": round(fpr, 6),
        "fnr": round(fnr, 6),
        "balanced_accuracy": round(0.5 * (rec + (1.0 - fpr)), 6),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
    }


def group_metrics(y, pred, source):
    out = {"combined": metrics(y, pred)}
    for s, name in SOURCE_NAMES.items():
        m = source == s
        out[name] = metrics(y[m], pred[m])
    return out


def calibrate_threshold(logits, y, max_fpr=TARGET_FPR, constraint_masks=None,
                        constraint_names=None):
    """Maximize accuracy subject to FPR < max_fpr on every supplied mask.

    Candidate thresholds are every observed integer Q12 logit plus max+1
    (predict everything negative). Predictions are logit >= threshold. Each
    constraint mask selects benign rows whose FPR must stay strictly below
    max_fpr. Ties break toward lower worst-case constraint FPR, then higher
    threshold.
    """
    logits = np.asarray(logits, dtype=np.int64)
    y = np.asarray(y, dtype=np.int64)
    if constraint_masks is None:
        constraint_masks = [np.ones(len(y), dtype=bool)]
    if constraint_names is None:
        constraint_names = [f"mask{i}" for i in range(len(constraint_masks))]
    n_mal = int((y == 1).sum())
    n_ben = int((y == 0).sum())
    cons = []
    for name, mask in zip(constraint_names, constraint_masks):
        mask = np.asarray(mask, dtype=bool)
        rows = (y == 0) & mask
        n_c = int(rows.sum())
        if n_c == 0:
            raise ValueError(f"constraint mask {name!r} selects no benign rows")
        cons.append((name, n_c, np.sort(logits[rows])))
    mal_sorted = np.sort(logits[y == 1])
    ben_sorted = np.sort(logits[y == 0])
    candidates = sorted(set(int(v) for v in np.unique(logits).tolist()) | {int(logits.max()) + 1})
    best = None
    for thr in candidates:
        tp = n_mal - int(np.searchsorted(mal_sorted, thr, side="left"))
        fp = n_ben - int(np.searchsorted(ben_sorted, thr, side="left"))
        tn = n_ben - fp
        fn = n_mal - tp
        acc = (tp + tn) / max(len(y), 1)
        per_mask = []
        ok = True
        for name, n_c, sorted_c in cons:
            fp_c = n_c - int(np.searchsorted(sorted_c, thr, side="left"))
            fpr_c = fp_c / max(n_c, 1)
            if fpr_c >= max_fpr:
                ok = False
                break
            per_mask.append({"name": name, "fpr": round(fpr_c, 6), "fp": int(fp_c),
                             "benign_rows": int(n_c)})
        if not ok:
            continue
        worst_fpr = max(item["fpr"] for item in per_mask)
        key = (acc, -worst_fpr, thr)
        if best is None or key > best[0]:
            best = (key, thr, acc, worst_fpr, per_mask, fp, {"tp": tp, "tn": tn, "fp": fp, "fn": fn})
    if best is None:
        raise RuntimeError("no threshold satisfies the FPR constraint")
    _, thr, acc, worst_fpr, per_mask, fp, conf = best
    if not (-0x80000000 <= thr <= 0x7FFFFFFF):
        raise OverflowError("calibrated threshold does not fit int32")
    return {
        "threshold_q12": int(thr),
        "threshold_logit": round(thr / SCALE, 6),
        "threshold_score": int(quantized_scores(np.array([thr]), build_sigmoid_lut())[0]),
        "val_accuracy": round(acc, 6),
        "val_fpr_constraint": round(worst_fpr, 6),
        "val_fpr_constraints": per_mask,
        "val_fpr_all_benign": round(fp / max(n_ben, 1), 6),
        "val_fpr_all_benign_fp": int(fp),
        "val_benign_rows": int(n_ben),
        "val_confusion": conf,
        "constraint": (f"accuracy maximized on held-out validation; FPR < {max_fpr} (strict) "
                       f"enforced on: {', '.join(constraint_names)}"),
    }


def target_check(m):
    return {
        "accuracy_target": TARGET_ACC,
        "fpr_target": TARGET_FPR,
        "accuracy": m["accuracy"],
        "fpr": m["fpr"],
        "accuracy_target_met": bool(m["accuracy"] >= TARGET_ACC),
        "fpr_target_met": bool(m["fpr"] < TARGET_FPR),
        "met": bool(m["accuracy"] >= TARGET_ACC and m["fpr"] < TARGET_FPR),
    }


# --------------------------------------------------------------------------
# Header / vectors export
# --------------------------------------------------------------------------
def fmt_int_array(name, arr, per_line=12, align=16):
    flat = np.asarray(arr, dtype=np.int64).reshape(-1)
    vals = [str(int(v)) for v in flat]
    lines = []
    for i in range(0, len(vals), per_line):
        lines.append("    " + ", ".join(vals[i:i + per_line]) + ",")
    return (f"static const int32_t {name}[{len(vals)}]\n"
            f"    __attribute__((section(\".guest2.ro\"), used, aligned({align}))) = {{\n"
            + "\n".join(lines) + "\n};\n")


def fmt_int_matrix(name, arr):
    rows, cols = arr.shape
    lines = []
    for r in range(rows):
        lines.append("    { " + ", ".join(str(int(v)) for v in arr[r]) + " },")
    return (f"static const int32_t {name}[{rows}][{cols}]\n"
            "    __attribute__((section(\".guest2.ro\"), used, aligned(16))) = {\n"
            + "\n".join(lines) + "\n};\n")


def export_header(path, meta, W, lut, threshold_q12, threshold_score):
    header = f"""/* Auto-generated by hypervisor/watchdog/ai/train_fast.py -- DO NOT EDIT.
 * Spliced two-branch Dom1 watchdog model: 2,723 parameters.
 * Branch A (hardware trap expert) 4->28->18 | Branch B (OS/Microsoft telemetry
 * expert) 6->40->20 | Fusion 38->24->1.
 * Trained on real Microsoft GUIDE adapter rows (64,132) + pinned Microsoft
 * BIG 2015 PE telemetry rows (10,868) + QEMU TCG Ring -1 trap windows (25,000
 * bootstrapped rows) = 100,000 rows. NOT PROMOTED: research/defensive
 * evaluation only; deterministic VT-d/AMD-Vi/SPTM/Dom1 policy stay
 * authoritative and the >=95% real held-out accuracy target is unmet on real
 * GUIDE data (see training-report.json).
 * dataset sha256: {meta['dataset_sha256']}
 * rows: {meta['rows']} | device: {meta['environment']['device']} | train: {meta['train_seconds']:.3f}s
 * quantized val acc: {meta['metrics']['quantized_at_threshold']['val']['combined']['accuracy']:.5f}
 *   microsoft_guide val acc: {meta['metrics']['quantized_at_threshold']['val']['microsoft_guide']['accuracy']:.5f} (FPR {meta['metrics']['quantized_at_threshold']['val']['microsoft_guide']['fpr']:.5f})
 *   microsoft_big_2015 val acc: {meta['metrics']['quantized_at_threshold']['val']['microsoft_big_2015']['accuracy']:.5f}
 *   qemu_trap val acc: {meta['metrics']['quantized_at_threshold']['val']['qemu_trap_windows']['accuracy']:.5f}
 * Q12 logit vs float: mean={meta['quantization']['logit_abs_diff_mean']:.4f} p99={meta['quantization']['logit_abs_diff_p99']:.4f}
 * weights sha256: {meta['quantization']['weights_sha256']}
 * Integer-only: Q20 first layers (folded normalization), Q12 deeper layers,
 * Q12 sigmoid LUT. Deterministic hypervisor checks ALWAYS stay authoritative. */
#pragma once
#include <stdint.h>

#define WATCHDOG_AI_Q1 {Q1}
#define WATCHDOG_AI_Q {Q}
#define WATCHDOG_AI_SCALE {SCALE}
#define WATCHDOG_AI_SIG_LUT_N {LUT_N}
#define WATCHDOG_AI_THRESHOLD_Q12 {int(threshold_q12)}
#define WATCHDOG_AI_THRESHOLD_SCORE {int(threshold_score)}

/* Branch A (hardware trap expert): 4 -> 28 (Q20, folded norm) -> ReLU -> 18 (Q12) -> ReLU. */
{fmt_int_matrix("watchdog_ai_a1_w_q20", W["a1_w_q20"])}
{fmt_int_array("watchdog_ai_a1_b_q20", W["a1_b_q20"])}
{fmt_int_matrix("watchdog_ai_a2_w_q12", W["a2_w_q12"])}
{fmt_int_array("watchdog_ai_a2_b_q12", W["a2_b_q12"])}
/* Branch B (OS & Microsoft telemetry expert): 6 -> 40 (Q20, folded norm) -> ReLU -> 20 (Q12) -> ReLU. */
{fmt_int_matrix("watchdog_ai_b1_w_q20", W["b1_w_q20"])}
{fmt_int_array("watchdog_ai_b1_b_q20", W["b1_b_q20"])}
{fmt_int_matrix("watchdog_ai_b2_w_q12", W["b2_w_q12"])}
{fmt_int_array("watchdog_ai_b2_b_q12", W["b2_b_q12"])}
/* Fusion: concat(A, B) = 38 -> 24 (Q12) -> ReLU -> 1 logit (Q12). */
{fmt_int_matrix("watchdog_ai_f1_w_q12", W["f1_w_q12"])}
{fmt_int_array("watchdog_ai_f1_b_q12", W["f1_b_q12"])}
{fmt_int_array("watchdog_ai_f2_w_q12", W["f2_w_q12"])}
static const int32_t watchdog_ai_f2_b_q12
    __attribute__((section(".guest2.ro"), used, aligned(4))) = {int(W["f2_b_q12"])};

/* sigmoid(logit) * 4096 for logit in [-8, 8] in 1/16 steps ({LUT_N} entries). */
{fmt_int_array("watchdog_ai_sig_lut_q12", lut)}
"""
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(header)


def write_vectors(path, X_test, rng, extra, W, lut, threshold_q12):
    idx = rng.choice(len(X_test), size=min(512, len(X_test)), replace=False)
    rows = [X_test[i] for i in sorted(idx.tolist())] + extra
    seen = set()
    lines = [
        "# f0 f1 f2 f3 f4 f5 f6 f7 f8 f9 expected_logit_q12 expected_score expected_anomalous",
        "# features: npf_read npf_write lstar dma class_mm burst tamper entity mitre severity",
        "# exact integer reference generated by train_fast.py; C must match bit-for-bit",
    ]
    for row in rows:
        key = tuple(int(v) for v in row)
        if len(key) != 10:
            raise ValueError(f"bad vector length {len(key)}")
        if key in seen:
            continue
        seen.add(key)
        vec = np.array([key], dtype=np.int64)
        lg = int(quantized_logits(vec, W)[0])
        sc = int(quantized_scores(np.array([lg]), lut)[0])
        an = 1 if lg >= threshold_q12 else 0
        lines.append(" ".join(str(v) for v in key) + f" {lg} {sc} {an}")
    with open(path, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return len(seen)


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------
def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--data", default=os.path.join(here, "data", "telemetry.npz"))
    ap.add_argument("--meta", default=os.path.join(here, "data", "dataset-meta.json"))
    ap.add_argument("--header", default=os.path.join(here, "watchdog_weights.h"))
    ap.add_argument("--vectors", default=os.path.join(here, "test_vectors.txt"))
    ap.add_argument("--report", default=os.path.join(here, "training-report.json"))
    ap.add_argument("--epochs", type=int, default=80)
    ap.add_argument("--batch", type=int, default=2048)
    ap.add_argument("--lr", type=float, default=3e-3)
    ap.add_argument("--weight-decay", type=float, default=1e-4)
    ap.add_argument("--gamma", type=float, default=2.0)
    ap.add_argument("--bce-mix", type=float, default=0.5)
    ap.add_argument("--seed", type=int, default=2026)
    args = ap.parse_args()

    with open(args.data, "rb") as f:
        dataset_sha = hashlib.sha256(f.read()).hexdigest()
    with open(args.meta, "rb") as f:
        meta_bytes = f.read()
    dataset_meta = json.loads(meta_bytes.decode("utf-8"))
    meta_sha = hashlib.sha256(meta_bytes).hexdigest()
    if dataset_meta.get("sha256") != dataset_sha:
        raise SystemExit(f"dataset-meta.json sha256 {dataset_meta.get('sha256')} != telemetry.npz {dataset_sha}")

    data = np.load(args.data, allow_pickle=False)
    X = data["X"].astype(np.int64)
    y = data["y"].astype(np.int64)
    source = data["source"].astype(np.int64)
    split = data["split"].astype(np.int64)
    assert X.shape == (100000, 10), X.shape
    assert np.all(X >= 0) and np.all(X == np.floor(X)), "features must be non-negative integers"
    assert set(np.unique(split).tolist()) == {0, 1, 2}
    assert set(np.unique(source).tolist()) == {0, 1, 2}

    tr = split == 0
    va = split == 1
    te = split == 2
    X_tr, y_tr = X[tr], y[tr]
    X_va, y_va = X[va], y[va]
    X_te, y_te = X[te], y[te]
    src_va, src_te = source[va], source[te]

    # Train-split normalization statistics (folded into Q20 first layers).
    mean64 = X_tr.mean(axis=0).astype(np.float64)
    std64 = np.maximum(X_tr.std(axis=0), 1e-6).astype(np.float64)
    mean32 = mean64.astype(np.float32)
    std32 = std64.astype(np.float32)
    X_tr_n = ((X_tr.astype(np.float32) - mean32) / std32).astype(np.float32)
    X_va_n = ((X_va.astype(np.float32) - mean32) / std32).astype(np.float32)
    X_te_n = ((X_te.astype(np.float32) - mean32) / std32).astype(np.float32)

    import torch
    import torch.nn as nn
    import torch.nn.functional as F

    class SplicedWatchdog(nn.Module):
        def __init__(self):
            super().__init__()
            self.a1 = nn.Linear(BRANCH_A_IN, BRANCH_A_HIDDEN)
            self.a2 = nn.Linear(BRANCH_A_HIDDEN, BRANCH_A_OUT)
            self.b1 = nn.Linear(BRANCH_B_IN, BRANCH_B_HIDDEN)
            self.b2 = nn.Linear(BRANCH_B_HIDDEN, BRANCH_B_OUT)
            self.f1 = nn.Linear(FUSION_IN, FUSION_HIDDEN)
            self.f2 = nn.Linear(FUSION_HIDDEN, 1)

        def forward(self, xa, xb):
            ha = torch.relu(self.a1(xa))
            ha = torch.relu(self.a2(ha))
            hb = torch.relu(self.b1(xb))
            hb = torch.relu(self.b2(hb))
            h = torch.cat([ha, hb], dim=1)
            return self.f2(torch.relu(self.f1(h))).squeeze(1)

    class ClassBalancedFocalBCE(nn.Module):
        """Class-balanced focal/BCE mix: 50% focal (gamma=2) + 50% BCE."""
        def __init__(self, w0, w1, gamma, bce_mix):
            super().__init__()
            self.register_buffer("class_w", torch.tensor([w0, w1], dtype=torch.float32))
            self.gamma = float(gamma)
            self.bce_mix = float(bce_mix)

        def forward(self, logits, targets):
            bce = F.binary_cross_entropy_with_logits(logits, targets, reduction="none")
            p = torch.sigmoid(logits)
            pt = torch.where(targets > 0.5, p, 1.0 - p)
            focal = (1.0 - pt).clamp_min(0.0).pow(self.gamma) * bce
            mixed = (1.0 - self.bce_mix) * focal + self.bce_mix * bce
            w = torch.where(targets > 0.5, self.class_w[1], self.class_w[0])
            return (w * mixed).mean()

    torch.manual_seed(args.seed)
    np.random.seed(args.seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(args.seed)
    use_cuda = torch.cuda.is_available()
    device = torch.device("cuda" if use_cuda else "cpu")
    dev_name = torch.cuda.get_device_name(0) if use_cuda else "CPU"

    model = SplicedWatchdog().to(device)
    n_params = sum(p.numel() for p in model.parameters())
    assert n_params == PARAMS, n_params
    print(f"torch={torch.__version__} device={device} ({dev_name}) params={n_params} "
          f"rows={len(y)} train={len(y_tr)} val={len(y_va)} test={len(y_te)}")

    n_tr = len(y_tr)
    n1 = int((y_tr == 1).sum())
    n0 = n_tr - n1
    w0 = n_tr / (2.0 * n0) if n0 else 0.0
    w1 = n_tr / (2.0 * n1) if n1 else 0.0
    print(f"class weights: benign={w0:.5f} malicious={w1:.5f} (n0={n0} n1={n1})")

    opt = torch.optim.AdamW(model.parameters(), lr=args.lr, weight_decay=args.weight_decay)
    sched = torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=args.epochs)
    loss_fn = ClassBalancedFocalBCE(w0, w1, args.gamma, args.bce_mix).to(device)

    def to_dev(arr, dtype):
        return torch.from_numpy(np.ascontiguousarray(arr, dtype=dtype)).to(device)

    Xa_tr = to_dev(X_tr_n[:, 0:BRANCH_A_IN], np.float32)
    Xb_tr = to_dev(X_tr_n[:, BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN], np.float32)
    y_tr_t = to_dev(y_tr, np.float32)
    Xa_va = to_dev(X_va_n[:, 0:BRANCH_A_IN], np.float32)
    Xb_va = to_dev(X_va_n[:, BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN], np.float32)
    Xa_te = to_dev(X_te_n[:, 0:BRANCH_A_IN], np.float32)
    Xb_te = to_dev(X_te_n[:, BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN], np.float32)

    if use_cuda:
        torch.cuda.synchronize()
    t0 = time.perf_counter()
    for ep in range(1, args.epochs + 1):
        perm = torch.randperm(len(y_tr), device=device)
        total_loss = 0.0
        steps = 0
        model.train()
        for i in range(0, len(y_tr), args.batch):
            idx = perm[i:i + args.batch]
            opt.zero_grad(set_to_none=True)
            logits = model(Xa_tr[idx], Xb_tr[idx])
            loss = loss_fn(logits, y_tr_t[idx])
            loss.backward()
            opt.step()
            total_loss += float(loss.item())
            steps += 1
        sched.step()
        if ep == 1 or ep == args.epochs or ep % 20 == 0:
            print(f"epoch {ep}/{args.epochs} loss={total_loss / steps:.5f} "
                  f"lr={sched.get_last_lr()[0]:.6f} elapsed={time.perf_counter() - t0:.2f}s")
    if use_cuda:
        torch.cuda.synchronize()
    train_s = time.perf_counter() - t0
    if train_s >= 45.0:
        raise SystemExit(f"training took {train_s:.2f}s, exceeds the 45 s budget")

    model.eval()
    with torch.no_grad():
        float_logit_va = model(Xa_va, Xb_va).cpu().numpy().astype(np.float64)
        float_logit_te = model(Xa_te, Xb_te).cpu().numpy().astype(np.float64)

    # ------------------------------------------------------------------ quantize
    def fold_first(w, b, mean, std):
        w_fold = w / std[None, :]
        b_fold = b - np.sum(w * mean[None, :] / std[None, :], axis=1)
        return w_fold, b_fold

    a1_w = model.a1.weight.detach().cpu().numpy().astype(np.float64)
    a1_b = model.a1.bias.detach().cpu().numpy().astype(np.float64)
    a2_w = model.a2.weight.detach().cpu().numpy().astype(np.float64)
    a2_b = model.a2.bias.detach().cpu().numpy().astype(np.float64)
    b1_w = model.b1.weight.detach().cpu().numpy().astype(np.float64)
    b1_b = model.b1.bias.detach().cpu().numpy().astype(np.float64)
    b2_w = model.b2.weight.detach().cpu().numpy().astype(np.float64)
    b2_b = model.b2.bias.detach().cpu().numpy().astype(np.float64)
    f1_w = model.f1.weight.detach().cpu().numpy().astype(np.float64)
    f1_b = model.f1.bias.detach().cpu().numpy().astype(np.float64)
    f2_w = model.f2.weight.detach().cpu().numpy().reshape(-1).astype(np.float64)
    f2_b = float(model.f2.bias.detach().cpu().numpy()[0])

    a1_w_fold, a1_b_fold = fold_first(a1_w, a1_b, mean64[0:BRANCH_A_IN], std64[0:BRANCH_A_IN])
    b1_w_fold, b1_b_fold = fold_first(b1_w, b1_b, mean64[BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN],
                                     std64[BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN])

    W = {
        "a1_w_q20": qround(a1_w_fold * (1 << Q1)).astype(np.int64),
        "a1_b_q20": qround(a1_b_fold * (1 << Q1)).astype(np.int64),
        "a2_w_q12": qround(a2_w * SCALE).astype(np.int64),
        "a2_b_q12": qround(a2_b * SCALE).astype(np.int64),
        "b1_w_q20": qround(b1_w_fold * (1 << Q1)).astype(np.int64),
        "b1_b_q20": qround(b1_b_fold * (1 << Q1)).astype(np.int64),
        "b2_w_q12": qround(b2_w * SCALE).astype(np.int64),
        "b2_b_q12": qround(b2_b * SCALE).astype(np.int64),
        "f1_w_q12": qround(f1_w * SCALE).astype(np.int64),
        "f1_b_q12": qround(f1_b * SCALE).astype(np.int64),
        "f2_w_q12": qround(f2_w * SCALE).astype(np.int64),
        "f2_b_q12": int(qround(f2_b * SCALE)),
    }
    lut = build_sigmoid_lut()

    weight_param_count = sum(int(np.asarray(v).size) for v in W.values())
    assert weight_param_count == PARAMS, weight_param_count
    for name, arr in list(W.items()) + [("lut", lut)]:
        if np.abs(np.asarray(arr)).max() >= (1 << 31):
            raise OverflowError(f"{name} does not fit int32")
    if not (-0x80000000 <= W["f2_b_q12"] <= 0x7FFFFFFF):
        raise OverflowError("f2_b_q12 does not fit int32")

    qlogit_va = quantized_logits(X_va, W)
    qlogit_te = quantized_logits(X_te, W)
    qscore_va = quantized_scores(qlogit_va, lut)
    qscore_te = quantized_scores(qlogit_te, lut)

    # ---------------------------------------------------- threshold calibration
    # Accuracy is maximized on the combined held-out validation split while
    # FPR < 0.5% is enforced on ALL benign rows (GUIDE + trap) and separately
    # on the real Microsoft GUIDE benign rows.
    calib = calibrate_threshold(
        qlogit_va, y_va, TARGET_FPR,
        constraint_masks=[np.ones(len(y_va), dtype=bool), src_va == 0],
        constraint_names=["all_benign", "microsoft_guide_benign"],
    )
    thr = calib["threshold_q12"]
    qpred_va = (qlogit_va >= thr).astype(np.int64)
    qpred_te = (qlogit_te >= thr).astype(np.int64)
    fpred_thr_va = (float_logit_va * SCALE >= thr).astype(np.int64)
    fpred_thr_te = (float_logit_te * SCALE >= thr).astype(np.int64)
    fpred_05_va = (float_logit_va >= 0.0).astype(np.int64)
    fpred_05_te = (float_logit_te >= 0.0).astype(np.int64)

    q_val_groups = group_metrics(y_va, qpred_va, src_va)
    q_test_groups = group_metrics(y_te, qpred_te, src_te)
    f05_val_groups = group_metrics(y_va, fpred_05_va, src_va)
    f05_test_groups = group_metrics(y_te, fpred_05_te, src_te)
    fthr_val_groups = group_metrics(y_va, fpred_thr_va, src_va)
    fthr_test_groups = group_metrics(y_te, fpred_thr_te, src_te)

    # Diagnostic only: best possible threshold on Microsoft GUIDE validation
    # alone under the same FPR<0.5% constraint, evaluated on GUIDE test.
    ms_va = src_va == 0
    ms_te = src_te == 0
    ms_calib = calibrate_threshold(qlogit_va[ms_va], y_va[ms_va], TARGET_FPR,
                                   constraint_masks=[np.ones(int(ms_va.sum()), dtype=bool)],
                                   constraint_names=["microsoft_guide_benign"])
    ms_thr = ms_calib["threshold_q12"]
    ms_diag = {
        "note": ("diagnostic threshold calibrated on Microsoft GUIDE validation only under "
                 "FPR<0.5%; NOT the deployed threshold; shows the real-data ceiling"),
        "threshold_q12": int(ms_thr),
        "val": metrics(y_va[ms_va], qlogit_va[ms_va] >= ms_thr),
        "test": metrics(y_te[ms_te], qlogit_te[ms_te] >= ms_thr),
    }

    # Diagnostic only: the threshold that would be picked if the FPR constraint
    # were evaluated on all benign validation rows only (including trap windows).
    comb_calib = calibrate_threshold(qlogit_va, y_va, TARGET_FPR,
                                     constraint_masks=[np.ones(len(y_va), dtype=bool)],
                                     constraint_names=["all_benign"])
    comb_thr = comb_calib["threshold_q12"]
    comb_diag = {
        "note": ("diagnostic threshold calibrated on the combined validation split with FPR<0.5% "
                 "evaluated over all benign rows only; NOT deployed because it can raise the real "
                 "Microsoft GUIDE FPR above 0.5%"),
        "threshold_q12": int(comb_thr),
        "val": group_metrics(y_va, qlogit_va >= comb_thr, src_va),
        "test": group_metrics(y_te, qlogit_te >= comb_thr, src_te),
    }

    logit_diff = np.abs(qlogit_te.astype(np.float64) - float_logit_te * SCALE)
    score_diff = np.abs(qscore_te.astype(np.float64) - np.round(
        (1.0 / (1.0 + np.exp(-np.clip(float_logit_te, -60, 60)))) * 1000.0))

    # ------------------------------------------------------------ hashes / sizes
    def blob_of(arrays):
        return b"".join(np.asarray(a, dtype="<i4").tobytes() for a in arrays)

    weight_order = ["a1_w_q20", "a1_b_q20", "a2_w_q12", "a2_b_q12",
                    "b1_w_q20", "b1_b_q20", "b2_w_q12", "b2_b_q12",
                    "f1_w_q12", "f1_b_q12", "f2_w_q12"]
    weights_sha = hashlib.sha256(blob_of([W[k] for k in weight_order] + [np.array([W["f2_b_q12"]])])).hexdigest()
    rodata_sha = hashlib.sha256(blob_of([W[k] for k in weight_order]
                                        + [np.array([W["f2_b_q12"]]), lut, np.array([thr])])).hexdigest()
    rodata_bytes = (PARAMS + LUT_N + 1) * 4

    # Live full-trace vector (must match Dom1 serial output).
    live_vec = np.array([LIVE_FULL_TRACE_VECTOR], dtype=np.int64)
    live_logit = int(quantized_logits(live_vec, W)[0])
    live_score = int(quantized_scores(np.array([live_logit]), lut)[0])
    live_anom = 1 if live_logit >= thr else 0
    live_norm = (np.array(LIVE_FULL_TRACE_VECTOR, dtype=np.float32) - mean32) / std32
    with torch.no_grad():
        live_float = float(model(
            torch.from_numpy(live_norm[0:BRANCH_A_IN][None, :]).to(device),
            torch.from_numpy(live_norm[BRANCH_A_IN:BRANCH_A_IN + BRANCH_B_IN][None, :]).to(device),
        ).cpu().numpy()[0])

    env = {
        "python": platform.python_version(),
        "numpy": np.__version__,
        "torch": torch.__version__,
        "cuda_available": bool(use_cuda),
        "cuda_version": torch.version.cuda,
        "device": dev_name,
        "torch_float32_matmul_precision": "default",
    }

    target_assessment = {
        "requirement": ">=95% accuracy and <0.5% FPR on held-out data (source-separated)",
        "combined_val": target_check(q_val_groups["combined"]),
        "combined_test": target_check(q_test_groups["combined"]),
        "microsoft_guide_val": target_check(q_val_groups["microsoft_guide"]),
        "microsoft_guide_test": target_check(q_test_groups["microsoft_guide"]),
        "microsoft_big_2015_val": target_check(q_val_groups["microsoft_big_2015"]),
        "microsoft_big_2015_test": target_check(q_test_groups["microsoft_big_2015"]),
        "qemu_trap_windows_val": target_check(q_val_groups["qemu_trap_windows"]),
        "qemu_trap_windows_test": target_check(q_test_groups["qemu_trap_windows"]),
        "fpr_target_met_on_real_guide_test": bool(q_test_groups["microsoft_guide"]["fpr"] < TARGET_FPR),
        "accuracy_target_met_on_real_guide_test": bool(q_test_groups["microsoft_guide"]["accuracy"] >= TARGET_ACC),
        "overall_met": bool(
            target_check(q_test_groups["combined"])["met"]
            and target_check(q_test_groups["microsoft_guide"])["met"]
            and target_check(q_test_groups["microsoft_big_2015"])["met"]
            and target_check(q_test_groups["qemu_trap_windows"])["met"]
        ),
        "verdict": (
            ("MET" if (target_check(q_test_groups["combined"])["met"]
                       and target_check(q_test_groups["microsoft_guide"])["met"]
                       and target_check(q_test_groups["microsoft_big_2015"])["met"]
                       and target_check(q_test_groups["qemu_trap_windows"])["met"]) else "UNMET")
            + f": real GUIDE test accuracy={q_test_groups['microsoft_guide']['accuracy']:.4f} "
              f"at FPR={q_test_groups['microsoft_guide']['fpr']:.4f}; BIG 2015 test recall="
              f"{q_test_groups['microsoft_big_2015']['accuracy']:.4f}; trap test accuracy="
              f"{q_test_groups['qemu_trap_windows']['accuracy']:.4f}. The >=95% target is "
              f"assessed on real GUIDE held-out rows, not diluted by bootstrapped trap windows."
        ),
    }

    meta = {
        "dataset": os.path.basename(args.data),
        "dataset_sha256": dataset_sha,
        "dataset_meta": os.path.basename(args.meta),
        "dataset_meta_sha256": meta_sha,
        "rows": int(len(y)),
        "benign": int((y == 0).sum()),
        "malicious": int((y == 1).sum()),
        "features": FEATURE_NAMES,
        "source_counts": {
            "microsoft_guide": int((source == 0).sum()),
            "qemu_trap_windows": int((source == 1).sum()),
            "microsoft_big_2015": int((source == 2).sum()),
        },
        "split": {"train": int(tr.sum()), "val": int(va.sum()), "test": int(te.sum())},
        "promoted": False,
        "promotion_note": ("research/defensive evaluation only: trained on a real Microsoft GUIDE "
                           "adapter slice + a tiny pinned Microsoft BIG 2015 PE telemetry shard + "
                           "QEMU TCG trap windows bootstrapped from one capture; the >=95% accuracy "
                           "target is assessed honestly on real GUIDE held-out data; deterministic "
                           "VT-d/AMD-Vi/SPTM/Dom1 policy remain authoritative"),
        "model": {
            "type": "spliced two-branch MLP",
            "branch_a": "4 -> 28 (Q20, folded norm) -> ReLU -> 18 (Q12) -> ReLU (662 params)",
            "branch_b": "6 -> 40 (Q20, folded norm) -> ReLU -> 20 (Q12) -> ReLU (1,100 params)",
            "fusion": "38 -> 24 (Q12) -> ReLU -> 24 -> 1 logit (Q12) (961 params)",
            "params": int(PARAMS),
            "param_breakdown": {"branch_a": PARAMS_A, "branch_b": PARAMS_B, "fusion": PARAMS_F},
            "param_count_verified": int(weight_param_count),
            "epochs": int(args.epochs),
            "batch": int(args.batch),
            "lr": float(args.lr),
            "weight_decay": float(args.weight_decay),
            "gamma": float(args.gamma),
            "bce_mix": float(args.bce_mix),
            "class_weights": {"benign": round(w0, 6), "malicious": round(w1, 6)},
            "optimizer": "AdamW + cosine annealing LR",
            "loss": "class-balanced focal/BCE mix: (1-bce_mix)*focal(gamma) + bce_mix*BCE, weighted by inverse class frequency",
            "dtype": "float32",
            "seed": int(args.seed),
        },
        "environment": env,
        "train_seconds": round(train_s, 3),
        "threshold_calibration": calib,
        "metrics": {
            "quantized_at_threshold": {"val": q_val_groups, "test": q_test_groups},
            "float_at_0.5": {"val": f05_val_groups, "test": f05_test_groups},
            "float_at_calibrated_threshold": {"val": fthr_val_groups, "test": fthr_test_groups},
        },
        "microsoft_guide_fpr_calibrated_diagnostic": ms_diag,
        "combined_only_calibration_diagnostic": comb_diag,
        "target_assessment": target_assessment,
        "quantization": {
            "scheme": "Q20 first layers (folded train-split mean/std), Q12 deeper layers + 257xQ12 sigmoid LUT, int64 accumulators",
            "q1": Q1,
            "q": Q,
            "scale": SCALE,
            "weights_sha256": weights_sha,
            "rodata_sha256": rodata_sha,
            "param_bytes": PARAMS * 4,
            "lut_bytes": LUT_N * 4,
            "rodata_bytes": rodata_bytes,
            "rodata_kib": round(rodata_bytes / 1024.0, 3),
            "logit_abs_diff_mean": round(float(logit_diff.mean()), 6),
            "logit_abs_diff_p50": round(float(np.percentile(logit_diff, 50)), 6),
            "logit_abs_diff_p99": round(float(np.percentile(logit_diff, 99)), 6),
            "logit_abs_diff_max": round(float(logit_diff.max()), 6),
            "score_abs_diff_mean": round(float(score_diff.mean()), 4),
            "score_abs_diff_p99": round(float(np.percentile(score_diff, 99)), 4),
            "score_abs_diff_max": int(score_diff.max()),
            "test_prediction_agreement_at_threshold": round(float((qpred_te == fpred_thr_te).mean()), 6),
            "test_logit_float_mean": round(float(float_logit_te.mean()), 6),
            "test_logit_quant_mean": round(float(qlogit_te.mean()) / SCALE, 6),
        },
        "live_full_trace_vector": {
            "features": LIVE_FULL_TRACE_VECTOR,
            "float_logit": round(live_float, 6),
            "logit_q12": live_logit,
            "score": live_score,
            "threshold_q12": int(thr),
            "anomalous": live_anom,
        },
        "honest_limits": [
            (f"The >=95% accuracy target is assessed on real held-out sources: at the deployed "
             f"threshold real Microsoft GUIDE test accuracy is {q_test_groups['microsoft_guide']['accuracy']:.4f} "
             f"with FPR {q_test_groups['microsoft_guide']['fpr']:.4f}; BIG 2015 test recall is "
             f"{q_test_groups['microsoft_big_2015']['accuracy']:.4f}. The 6-input adapter projection of "
             f"GUIDE caps accuracy far below 95% at <0.5% FPR; the target is reported honestly as unmet "
             f"unless the actual metrics say otherwise."),
            ("Microsoft GUIDE rows are Branch-A zero (no hardware traps in GUIDE) and their Branch B inputs "
             "come from deterministic adapters fitted on the sampled GUIDE train split; entity_anomaly_score is "
             "a smoothed Naive-Bayes projection, not a live OS sensor."),
            ("Microsoft BIG 2015 rows are a tiny pinned 10,868-row public CSV shard (8.47 MB) of PE byte "
             "histograms/file metadata, all malicious, with no benign PE rows and no native MITRE or alert "
             "severity labels; mitre_tactic_flags and severity_grade_score are deterministic proxies."),
            ("QEMU trap-window metrics are near-perfect by construction: 25,000 windows are bootstrapped "
             "from ONE 36-record QEMU TCG capture (61 distinct malicious and 83 distinct benign windows); "
             "they are NOT 25,000 independent hardware events and QEMU TCG timing is synthetic."),
            ("Combined metrics average the real GUIDE rows (64.1% of the blend), the BIG 2015 rows (10.9%), "
             "and the bootstrapped trap rows (25%); combined accuracy is therefore not a real-world accuracy estimate."),
            ("The deployed threshold maximizes combined validation accuracy subject to FPR < 0.5% on both "
             "all benign rows and real Microsoft GUIDE benign rows; the combined-only and GUIDE-only "
             "calibration diagnostics are reported separately and are not deployed."),
            ("Advisory only: deterministic VT-d/AMD-Vi/SPTM/Dom1 device policy remain authoritative; the model "
             "never blocks, grants, or rewrites permissions and is not promoted to production policy."),
        ],
    }

    export_header(args.header, meta, W, lut, thr, calib["threshold_score"])
    os.makedirs(os.path.dirname(os.path.abspath(args.report)), exist_ok=True)
    with open(args.report, "w", newline="\n") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")

    rng = np.random.default_rng(args.seed ^ 0x5A5A)
    extra = [
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        LIVE_FULL_TRACE_VECTOR,
        [1, 1, 1, 1, 0, 0, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1000, 0, 0],
        [0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
        [0, 0, 0, 0, 1, 32768, 2, 1000, 0xFF, 1000],
        [0, 0, 0, 0, 0, 524288, 0, 0, 0, 0],
        [0, 0, 0, 0, 0, 4096, 0, 0, 0, 0],
        [0, 0, 0, 0, 4, 4096, 5, 0, 0x55, 0],
        [1, 0, 0, 0, 0, 256, 0, 100, 1, 50],
        [0, 1, 1, 1, 2, 2048, 4, 550, 0x1F, 400],
        [100, 100, 50, 100, 5, 5, 20, 1000, 0xFF, 1000],
        [0, 0, 0, 0, 0, 1048576, 0, 1000, 0x20, 500],
        [2, 3, 1, 0, 2, 0, 5, 1000, 0xD7, 480],
    ]
    nvec = write_vectors(args.vectors, X_te, rng, extra, W, lut, thr)

    qv = q_val_groups
    qt = q_test_groups
    print(f"DONE train_time={train_s:.3f}s params={PARAMS} threshold_q12={thr} "
          f"(score {calib['threshold_score']})")
    for tag, g in (("val ", qv), ("test", qt)):
        print(f"  {tag} combined acc={g['combined']['accuracy']:.5f} fpr={g['combined']['fpr']:.5f} | "
              f"GUIDE acc={g['microsoft_guide']['accuracy']:.5f} fpr={g['microsoft_guide']['fpr']:.5f} | "
              f"BIG acc={g['microsoft_big_2015']['accuracy']:.5f} fpr={g['microsoft_big_2015']['fpr']:.5f} | "
              f"TRAP acc={g['qemu_trap_windows']['accuracy']:.5f} fpr={g['qemu_trap_windows']['fpr']:.5f}")
    print(f"  GUIDE-only diagnostic threshold={ms_thr} val_acc={ms_diag['val']['accuracy']:.5f} "
          f"test_acc={ms_diag['test']['accuracy']:.5f} test_fpr={ms_diag['test']['fpr']:.5f}")
    print(f"  float@0.5 test combined={f05_test_groups['combined']['accuracy']:.5f} "
          f"GUIDE={f05_test_groups['microsoft_guide']['accuracy']:.5f} "
          f"BIG={f05_test_groups['microsoft_big_2015']['accuracy']:.5f} "
          f"TRAP={f05_test_groups['qemu_trap_windows']['accuracy']:.5f}")
    print(f"  quant logit diff mean={logit_diff.mean():.4f} p99={np.percentile(logit_diff, 99):.4f} "
          f"max={logit_diff.max():.2f} rodata={rodata_bytes}B")
    print(f"  live vector {LIVE_FULL_TRACE_VECTOR}: float={live_float:.4f} "
          f"logit_q12={live_logit} score={live_score} anomalous={live_anom}")
    print(f"  target >=95% acc & <0.5% FPR: combined_test={target_assessment['combined_test']['met']} "
          f"microsoft_guide_test={target_assessment['microsoft_guide_test']['met']} "
          f"microsoft_big_test={target_assessment['microsoft_big_2015_test']['met']} "
          f"trap_test={target_assessment['qemu_trap_windows_test']['met']} "
          f"overall={target_assessment['overall_met']}")
    print(f"wrote {args.header}, {args.vectors} ({nvec} vectors), {args.report}")
    print(f"weights_sha256={weights_sha}")
    print(f"rodata_sha256={rodata_sha}")


if __name__ == "__main__":
    main()
