#!/usr/bin/env python3
"""Build the SENTINEL Dom1 watchdog dataset (75,000 rows).

Two real sources, blended 50,000 + 25,000:

  A. Microsoft GUIDE Security Incident Prediction slice (50,000 rows):
     unauthenticated preprocessed CSV shard from the public GitHub repo
     malakfaour/SOC-Intelligence pinned at commit
     9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a (data/processed/v1/X_*.csv and
     y_*.csv, 99,475 rows total).  Upstream label map TP->2, BP->1, FP->0;
     binary label: TruePositive(2) = malicious/incident (1), BP+FP = benign (0).
     Sample 25,000 malicious + 25,000 benign rows without replacement and split
     them by IncidentId hash (70/15/15, same incident never crosses splits).
     The shard has no hypervisor traps, so Branch A inputs are zero.  Branch B
     inputs are produced by a deterministic adapter fitted on the train split
     only (alert burst bucket, zero-field tamper flags, zero-field device
     context mismatches, smoothed Naive-Bayes entity anomaly score).

  B. Ring -1 hardware trap windows (25,000 rows):
     bootstrapped with replacement from ONE real QEMU TCG capture of the
     SENTINEL AMD SVM hypervisor (watchdog/ai/data/qemu_ring_trace.txt,
     15 records: 7 PCI probes, edu DMA fault, VMMCALL, LSTAR/EFER WRMSR traps,
     CR0/CR4 write traps, NPF write, NPF read).  12,500 windows contain at
     least one violation (malicious); 12,500 contain none (benign).  Features
     are computed with the same rules Dom1 uses (watchdog_ai_finalize_features
     and the guest2_svm.S ring consumer).

Every remote file is pinned by SHA-256; fetch failures or hash mismatches abort
without writing a dataset.  The builder never fabricates rows.

Outputs:
  data/telemetry.npz      X [75000,8] int32, y/source/split int8
  data/dataset-meta.json  SHA-256s, provenance, adapter spec, split counts, limits
"""

import argparse
import csv
import hashlib
import io
import json
import math
import re
import sys
import time
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

REPO = "malakfaour/SOC-Intelligence"
COMMIT = "9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/data/processed/v1"
UPSTREAM_DOC = f"https://github.com/{REPO}/blob/{COMMIT}/PREPROCESSING_IMPLEMENTATION.md"

# Pinned size/rows/SHA-256 of the six upstream CSVs (fetched 2026-12-21).
SOURCE_FILES = {
    "X_train.csv": {"bytes": 34228727, "rows": 69631,
                    "sha256": "8215882a851de692ffd10d6637604b51f8f9b7dc4c942a746bc2b3e73bf27646"},
    "y_train.csv": {"bytes": 139276, "rows": 69631,
                    "sha256": "aaf7841817a1d43fc53afa50902451a7ee615e95994292c1fd22fe2a67837603"},
    "X_val.csv": {"bytes": 7335264, "rows": 14922,
                  "sha256": "5ae5ac787daf00f807aef1e06ccc4b40ebaf51ad61b790aeeadb63edd3bd212b"},
    "y_val.csv": {"bytes": 29858, "rows": 14922,
                  "sha256": "b647280712735e3b13cf2355986399de9a365e4286c0789ef9991526f4d88766"},
    "X_test.csv": {"bytes": 7336808, "rows": 14922,
                   "sha256": "d79f8bba4932f6662a6e9590c145c752ad711333ddb44836ead47dd8d0dec4b7"},
    "y_test.csv": {"bytes": 29858, "rows": 14922,
                   "sha256": "969de421eee20c227a857c6897123a752000e1f60507bd73203d58427974389b"},
}

MS_TOTAL = 50000
MS_PER_CLASS = 25000
TRAP_TOTAL = 25000
TRAP_PER_CLASS = 12500
ALPHA = 5.0
SEED = 2026
PM_HZ = 3579545  # ACPI PM timer frequency

FEATURE_NAMES = [
    "npf_read_faults", "npf_write_faults", "lstar_msr_writes", "dma_faults",
    "device_class_mismatch", "alert_burst_rate_us", "tamper_flag_count",
    "entity_anomaly_score",
]

TAMPER_FIELDS = ["OrgId", "IncidentId", "IpAddress", "State", "City",
                 "CountryCode", "AlertTitle", "DetectorId"]
DEVICE_FIELDS = ["DeviceId", "DeviceName", "OSFamily", "OSVersion", "RegistryKey",
                 "RegistryValueName", "RegistryValueData", "ApplicationId",
                 "ApplicationName", "NetworkMessageId"]
NB_FIELDS = [
    "AlertTitle", "DetectorId", "Category", "MitreTechniques", "EntityType",
    "EvidenceRole", "SuspicionLevel", "LastVerdict", "ThreatFamily", "OrgId",
    "State", "City", "CountryCode", "OSFamily", "OSVersion", "RegistryKey",
    "RegistryValueName", "RegistryValueData", "ApplicationId", "ApplicationName",
    "FileName", "FolderPath", "Sha256", "IpAddress", "Url", "DeviceName",
    "NetworkMessageId", "AccountName", "AccountUpn", "Roles", "ResourceType",
    "AntispamDirection", "ActionGrouped", "ActionGranular", "Timestamp",
]

# Live Dom1 feature vector for the full 15-record capture (guest2_svm.S +
# watchdog_ai_finalize_features on the same trace): npf_read=1, npf_write=1,
# lstar=1, dma=1, class_mm=3, burst=0x200, tamper=4, entity=1000.
EXPECTED_LIVE_FULL_WINDOW = [1, 1, 1, 1, 3, 512, 4, 1000]


def fail(msg):
    raise SystemExit(f"[FAIL] {msg}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_pinned(name, cache_dir):
    meta = SOURCE_FILES[name]
    url = f"{RAW_BASE}/{name}"
    path = cache_dir / name
    if path.exists():
        if path.stat().st_size == meta["bytes"] and sha256_file(path) == meta["sha256"]:
            print(f"[cache] {name} sha256 OK")
            return path, url
        print(f"[cache] {name} present but does not match pinned hash; refetching")
    cache_dir.mkdir(parents=True, exist_ok=True)
    print(f"[fetch] {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel-dataset-builder/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            if resp.status != 200:
                fail(f"GET {url} returned HTTP {resp.status}")
            data = resp.read()
    except Exception as exc:  # noqa: BLE001 - explicit failure, never fabricate
        fail(f"could not fetch {url}: {exc}; refusing to fabricate rows")
    got = hashlib.sha256(data).hexdigest()
    if len(data) != meta["bytes"]:
        fail(f"{name}: size {len(data)} != pinned {meta['bytes']}")
    if got != meta["sha256"]:
        fail(f"{name}: sha256 {got} != pinned {meta['sha256']}")
    path.write_bytes(data)
    return path, url


def load_x(path, expected_rows):
    with open(path, newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        rows = []
        for row in reader:
            if not row:
                continue
            try:
                rows.append([float(v) for v in row])
            except ValueError as exc:
                fail(f"{path}: non-numeric value: {exc}")
    if len(rows) != expected_rows:
        fail(f"{path}: {len(rows)} rows != pinned {expected_rows}")
    if len(header) != 44:
        fail(f"{path}: {len(header)} columns != 44")
    return header, np.asarray(rows, dtype=np.float64)


def load_y(path, expected_rows):
    with open(path, newline="") as fh:
        reader = csv.reader(fh)
        header = next(reader)
        if header != ["IncidentGrade"]:
            fail(f"{path}: unexpected header {header}")
        vals = [int(row[0]) for row in reader if row]
    if len(vals) != expected_rows:
        fail(f"{path}: {len(vals)} labels != pinned {expected_rows}")
    return np.asarray(vals, dtype=np.int64)


def bucket_burst_us(us):
    """Identical to watchdog_ai_bucket_burst_us(): 0->0, clamp [1, 2^20],
    round down to the nearest power of two."""
    us = int(us)
    if us <= 0:
        return 0
    if us > (1 << 20):
        us = 1 << 20
    return 1 << (us.bit_length() - 1)


def stable_u32(inc, salt=0):
    """Deterministic 32-bit multiplicative hash of an integer incident id."""
    arr = np.asarray(inc, dtype=np.uint64)
    return ((arr * np.uint64(2654435761) + np.uint64(salt)) & np.uint64(0xFFFFFFFF))


def nb_fit(cols, y):
    n1 = int((y == 1).sum())
    n0 = len(y) - n1
    stats = []
    for col in cols:
        c1 = Counter(col[y == 1].tolist())
        c0 = Counter(col[y == 0].tolist())
        d1 = n1 + ALPHA * (len(c1) + 1)
        d0 = n0 + ALPHA * (len(c0) + 1)
        stats.append((c1, c0, math.log(d0) - math.log(d1)))
    return stats


def nb_logit(stats, cols):
    out = np.zeros(len(cols[0]), dtype=np.float64)
    for (c1, c0, const), col in zip(stats, cols):
        uniq, inv = np.unique(col, return_inverse=True)
        table = np.empty(len(uniq), dtype=np.float64)
        for k, v in enumerate(uniq.tolist()):
            table[k] = math.log(c1.get(v, 0) + ALPHA) - math.log(c0.get(v, 0) + ALPHA) + const
        out += table[inv]
    return out


def sigmoid(z):
    out = np.empty_like(z)
    pos = z >= 0
    out[pos] = 1.0 / (1.0 + np.exp(-z[pos]))
    ez = np.exp(z[~pos])
    out[~pos] = ez / (1.0 + ez)
    return out


def parse_trace(path):
    records = []
    end_count = None
    if not path.exists():
        fail(f"missing Ring -1 trace {path}")
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[HV] TRACE_END"):
            m = re.search(r"count=(0x[0-9a-fA-F]+|\d+)", line)
            if not m:
                fail(f"malformed TRACE_END line: {line}")
            end_count = int(m.group(1), 0)
            continue
        if line.startswith("[HV] TRACE "):
            body = line[len("[HV] TRACE "):]
            fields = {}
            for tok in body.split():
                if "=" not in tok:
                    fail(f"malformed TRACE token {tok!r}")
                k, v = tok.split("=", 1)
                fields[k] = int(v, 0)
            for k in ("seq", "type", "reason", "gpa", "aux", "dt_ticks"):
                if k not in fields:
                    fail(f"TRACE record missing {k}: {line}")
            records.append(fields)
    if not records:
        fail(f"no [HV] TRACE records in {path}")
    if end_count is None:
        fail("trace missing [HV] TRACE_END count")
    if end_count != len(records):
        fail(f"TRACE_END count {end_count} != parsed records {len(records)}")
    return records


def is_violation(rec):
    t = rec["type"]
    if t in (1, 5, 7):  # NPF, VT-d DMA fault, CR0/CR4 tamper trap
        return True
    if t == 2 and rec["aux"] == 1 and rec["gpa"] in (0xC0000082, 0xC0000080):
        return True  # LSTAR / EFER WRMSR tamper trap
    return False


def window_features(records, start, length):
    """Compute the 8 Dom1 features for a cyclic contiguous window of records."""
    n = len(records)
    window = [records[(start + i) % n] for i in range(length)]
    npf_read = npf_write = lstar = dma = class_mm = tamper = 0
    gaps = []
    for rec in window:
        t, aux, gpa = rec["type"], rec["aux"], rec["gpa"]
        if t == 1:
            if aux & 2:
                npf_write += 1
            else:
                npf_read += 1
        elif t == 2:
            if aux == 1:
                if gpa == 0xC0000082:
                    lstar += 1
                    tamper += 1
                elif gpa == 0xC0000080:
                    tamper += 1
        elif t == 5:
            dma += 1
        elif t == 7:
            tamper += 1
        elif t == 4:
            base_class = (aux >> 24) & 0xFF
            if base_class not in (0x06, 0x03, 0x01):
                class_mm += 1
        if t != 4 and rec["dt_ticks"] > 0:
            gaps.append(rec["dt_ticks"])
    if gaps:
        mean_ticks = sum(gaps) / len(gaps)
        burst = bucket_burst_us(int(round(mean_ticks * 1_000_000.0 / PM_HZ)))
    else:
        burst = 0
    entity = min(1000, 100 * npf_read + 100 * npf_write + 150 * lstar +
                 200 * dma + 25 * class_mm + 100 * tamper)
    label = 1 if any(is_violation(r) for r in window) else 0
    return [npf_read, npf_write, lstar, dma, class_mm, burst, tamper, entity], label


def save_npz_deterministic(path, arrays):
    """Write a deterministic compressed .npz (fixed zip timestamps)."""
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for name, arr in arrays.items():
            buf = io.BytesIO()
            np.save(buf, arr, allow_pickle=False)
            info = zipfile.ZipInfo(f"{name}.npy", date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o600 << 16
            zf.writestr(info, buf.getvalue())


def split_counts(y, split):
    out = {}
    for sp, name in ((0, "train"), (1, "val"), (2, "test")):
        m = split == sp
        out[name] = {"rows": int(m.sum()), "malicious": int((y[m] == 1).sum()),
                     "benign": int((y[m] == 0).sum())}
    return out


def main():
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache-dir", default=str(here / "data" / ".cache" / f"guide-{COMMIT[:12]}"))
    ap.add_argument("--trace", default=str(here / "data" / "qemu_ring_trace.txt"))
    ap.add_argument("--out", default=str(here / "data" / "telemetry.npz"))
    ap.add_argument("--meta", default=str(here / "data" / "dataset-meta.json"))
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()

    t0 = time.time()
    cache_dir = Path(args.cache_dir)
    trace_path = Path(args.trace)

    # ---------------------------------------------------------------- fetch
    paths = {}
    urls = {}
    for name in SOURCE_FILES:
        paths[name], urls[name] = fetch_pinned(name, cache_dir)

    # ------------------------------------------------------------- load GUIDE
    header = None
    xs, ys, orig_split = [], [], []
    for tag, sp in (("train", 0), ("val", 1), ("test", 2)):
        hdr, x = load_x(paths[f"X_{tag}.csv"], SOURCE_FILES[f"X_{tag}.csv"]["rows"])
        if header is None:
            header = hdr
        elif hdr != header:
            fail(f"column header mismatch in X_{tag}.csv")
        y3 = load_y(paths[f"y_{tag}.csv"], SOURCE_FILES[f"y_{tag}.csv"]["rows"])
        xs.append(x)
        ys.append(y3)
        orig_split.append(np.full(len(y3), sp, dtype=np.int8))
    X_all = np.concatenate(xs, axis=0)
    y3_all = np.concatenate(ys, axis=0)
    orig_split_all = np.concatenate(orig_split, axis=0)
    if X_all.shape != (99475, 44):
        fail(f"unexpected pooled shape {X_all.shape}")
    if not np.isin(y3_all, [0, 1, 2]).all():
        fail("unexpected 3-way labels outside {0,1,2}")
    col = {name: i for i, name in enumerate(header)}
    for name in set(TAMPER_FIELDS + DEVICE_FIELDS + NB_FIELDS + ["IncidentId"]):
        if name not in col:
            fail(f"column {name} missing from shard")

    yb_all = (y3_all == 2).astype(np.int64)
    class3 = {int(k): int(v) for k, v in Counter(y3_all.tolist()).items()}
    print(f"[guide] pooled {X_all.shape[0]} rows; 3-way counts {class3}; "
          f"TP={int(yb_all.sum())} benign={int((yb_all == 0).sum())}")

    inc_f = X_all[:, col["IncidentId"]]
    inc_all = inc_f.astype(np.int64)
    if not np.array_equal(inc_f, inc_all.astype(np.float64)):
        fail("IncidentId contains non-integer values")
    inc_counts = Counter(inc_all.tolist())

    # ---------------------------------------------------- balanced MS sample
    rng = np.random.default_rng(args.seed)
    tp_idx = np.where(yb_all == 1)[0]
    neg_idx = np.where(yb_all == 0)[0]
    if len(tp_idx) < MS_PER_CLASS or len(neg_idx) < MS_PER_CLASS:
        fail("not enough GUIDE rows per class for balanced 25k/25k sample")
    tp_sel = rng.choice(tp_idx, MS_PER_CLASS, replace=False)
    neg_sel = rng.choice(neg_idx, MS_PER_CLASS, replace=False)
    ms_idx = np.concatenate([tp_sel, neg_sel])
    rng.shuffle(ms_idx)
    y_ms = yb_all[ms_idx].astype(np.int64)
    X_ms = X_all[ms_idx]
    inc_ms = inc_all[ms_idx]

    # incident-grouped split (~70/15/15)
    bucket = (stable_u32(inc_ms) % np.uint64(100)).astype(np.int64)
    ms_split = np.where(bucket < 70, 0, np.where(bucket < 85, 1, 2)).astype(np.int8)

    # Branch B adapter: burst bucket, tamper flags, device mismatch
    alerts = np.array([inc_counts[int(v)] for v in inc_ms.tolist()], dtype=np.int64)
    raw_us = 1_000_000 // alerts
    burst_ms = np.array([bucket_burst_us(v) for v in raw_us.tolist()], dtype=np.int64)
    zero_ms = (X_ms == 0.0)
    tamper_ms = zero_ms[:, [col[f] for f in TAMPER_FIELDS]].sum(axis=1).astype(np.int64)
    devmm_ms = zero_ms[:, [col[f] for f in DEVICE_FIELDS]].sum(axis=1).astype(np.int64)

    # entity anomaly score: smoothed NB, 5-fold incident-grouped OOF on train,
    # full-train model applied to val/test.
    nb_cols = [X_ms[:, col[f]] for f in NB_FIELDS]
    train_rows = np.where(ms_split == 0)[0]
    if len(train_rows) == 0:
        fail("empty Microsoft train split")
    folds = (stable_u32(inc_ms, salt=0x9E3779B9) % np.uint64(5)).astype(np.int64)
    entity_logit = np.zeros(len(ms_idx), dtype=np.float64)
    t_nb = time.time()
    for k in range(5):
        fit_rows = train_rows[folds[train_rows] != k]
        hold_rows = train_rows[folds[train_rows] == k]
        if len(hold_rows) == 0:
            continue
        stats = nb_fit([c[fit_rows] for c in nb_cols], y_ms[fit_rows])
        entity_logit[hold_rows] = nb_logit(stats, [c[hold_rows] for c in nb_cols])
    stats_full = nb_fit([c[train_rows] for c in nb_cols], y_ms[train_rows])
    for sp in (1, 2):
        rows = np.where(ms_split == sp)[0]
        if len(rows):
            entity_logit[rows] = nb_logit(stats_full, [c[rows] for c in nb_cols])
    entity_ms = np.clip(np.rint(1000.0 * sigmoid(entity_logit)), 0, 1000).astype(np.int64)
    print(f"[adapter] NB OOF + full-train scoring done in {time.time() - t_nb:.1f}s")

    ms_feats = np.zeros((MS_TOTAL, 8), dtype=np.int64)
    ms_feats[:, 4] = devmm_ms
    ms_feats[:, 5] = burst_ms
    ms_feats[:, 6] = tamper_ms
    ms_feats[:, 7] = entity_ms

    # --------------------------------------------------- Ring -1 trap windows
    records = parse_trace(trace_path)
    n_rec = len(records)
    full_feats, full_label = window_features(records, 0, n_rec)
    if full_label != 1:
        fail("full trace should contain violations")
    if full_feats != EXPECTED_LIVE_FULL_WINDOW:
        fail(f"full-window adapter features {full_feats} != live Dom1 "
             f"{EXPECTED_LIVE_FULL_WINDOW}; Python/Dom1 adapter mismatch")
    print(f"[trace] {n_rec} records; full-window features {full_feats} match live Dom1")

    viol_idx = [i for i, r in enumerate(records) if is_violation(r)]
    if not viol_idx:
        fail("trace has no violation records")
    # contiguous non-violation runs (non-cyclic) and all benign windows L=1..4
    runs = []
    i = 0
    while i < n_rec:
        if is_violation(records[i]):
            i += 1
            continue
        j = i
        while j < n_rec and not is_violation(records[j]):
            j += 1
        runs.append((i, j))
        i = j
    benign_windows = []
    for a, b in runs:
        for length in range(1, 5):
            for start in range(a, b - length + 1):
                benign_windows.append((start, length))
    if not benign_windows:
        fail("trace has no contiguous benign window")
    # number of distinct malicious windows (anchored at >=1 violation, cyclic, L=1..4)
    mal_set = set()
    for anchor in viol_idx:
        for length in range(1, 5):
            for off in range(length):
                mal_set.add(((anchor - off) % n_rec, length))
    print(f"[trace] violations={len(viol_idx)} benign_runs={len(runs)} "
          f"distinct_benign_windows={len(benign_windows)} distinct_malicious_windows={len(mal_set)}")

    rng_t = np.random.default_rng(args.seed + 17)
    mal_feats = np.zeros((TRAP_PER_CLASS, 8), dtype=np.int64)
    mal_split = np.zeros(TRAP_PER_CLASS, dtype=np.int8)
    for k in range(TRAP_PER_CLASS):
        anchor = viol_idx[int(rng_t.integers(0, len(viol_idx)))]
        length = int(rng_t.integers(1, 5))
        off = int(rng_t.integers(0, length))
        feats, label = window_features(records, (anchor - off) % n_rec, length)
        if label != 1:
            fail("malicious window without violation")
        mal_feats[k] = feats
    ben_feats = np.zeros((TRAP_PER_CLASS, 8), dtype=np.int64)
    ben_split = np.zeros(TRAP_PER_CLASS, dtype=np.int8)
    for k in range(TRAP_PER_CLASS):
        start, length = benign_windows[int(rng_t.integers(0, len(benign_windows)))]
        feats, label = window_features(records, start, length)
        if label != 0:
            fail("benign window contains violation")
        ben_feats[k] = feats
    # stratified 70/15/15 split per class: 8750 train / 1875 val / 1875 test
    for perm, sp in ((rng_t.permutation(TRAP_PER_CLASS), mal_split),
                     (rng_t.permutation(TRAP_PER_CLASS), ben_split)):
        sp[perm[:8750]] = 0
        sp[perm[8750:10625]] = 1
        sp[perm[10625:]] = 2

    # -------------------------------------------------------------- combine
    X = np.zeros((MS_TOTAL + TRAP_TOTAL, 8), dtype=np.int32)
    y = np.zeros(MS_TOTAL + TRAP_TOTAL, dtype=np.int8)
    source = np.zeros(MS_TOTAL + TRAP_TOTAL, dtype=np.int8)
    split = np.zeros(MS_TOTAL + TRAP_TOTAL, dtype=np.int8)
    X[:MS_TOTAL] = ms_feats.astype(np.int32)
    y[:MS_TOTAL] = y_ms.astype(np.int8)
    source[:MS_TOTAL] = 0
    split[:MS_TOTAL] = ms_split
    X[MS_TOTAL:MS_TOTAL + TRAP_PER_CLASS] = mal_feats.astype(np.int32)
    y[MS_TOTAL:MS_TOTAL + TRAP_PER_CLASS] = 1
    source[MS_TOTAL:MS_TOTAL + TRAP_PER_CLASS] = 1
    split[MS_TOTAL:MS_TOTAL + TRAP_PER_CLASS] = mal_split
    off = MS_TOTAL + TRAP_PER_CLASS
    X[off:] = ben_feats.astype(np.int32)
    y[off:] = 0
    source[off:] = 1
    split[off:] = ben_split

    if X.shape != (75000, 8) or int((y == 1).sum()) != 37500 or int((y == 0).sum()) != 37500:
        fail("combined dataset shape/balance check failed")
    if (X < 0).any():
        fail("negative feature values")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    save_npz_deterministic(out_path, {"X": X, "y": y, "source": source, "split": split})
    out_sha = sha256_file(out_path)

    # ---------------------------------------------------------------- meta
    meta = {
        "dataset": out_path.name,
        "sha256": out_sha,
        "bytes": out_path.stat().st_size,
        "built_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "builder": "build_dataset.py",
        "rows": 75000,
        "features": FEATURE_NAMES,
        "arrays": {
            "X": "[75000,8] int32 feature matrix in `features` order",
            "y": "[75000] int8 binary label (1 malicious/incident, 0 benign)",
            "source": "[75000] int8 0 = Microsoft GUIDE adapter row, 1 = QEMU Ring -1 trap window",
            "split": "[75000] int8 0 = train, 1 = val, 2 = test",
        },
        "label_rule": ("1 = confirmed malicious/incident (Microsoft GUIDE TruePositive or Ring -1 "
                       "trap window containing >=1 violation); 0 = benign (GUIDE BenignPositive/"
                       "FalsePositive or trap window containing no violation)"),
        "combined_split_counts": split_counts(y, split),
        "microsoft_guide": {
            "repo": REPO,
            "pinned_commit": COMMIT,
            "preprocessing_doc": UPSTREAM_DOC,
            "upstream_dataset": ("Microsoft GUIDE Security Incident Prediction preprocessed shard "
                                 "(44 columns; categoricals frequency-encoded proportions, IDs "
                                 "label-encoded; not the raw multi-GB GUIDE archive)"),
            "source_files": [
                {"name": name, "url": urls[name], "bytes": SOURCE_FILES[name]["bytes"],
                 "rows": SOURCE_FILES[name]["rows"], "sha256": SOURCE_FILES[name]["sha256"]}
                for name in SOURCE_FILES
            ],
            "label_mapping": {"TP": 2, "BP": 1, "FP": 0},
            "binary_label": "TruePositive(2) -> 1; BenignPositive(1)+FalsePositive(0) -> 0",
            "shard_totals": {
                "rows": int(len(y3_all)),
                "three_way_counts": class3,
                "by_upstream_split": {
                    tag: {"rows": int((orig_split_all == sp).sum()),
                          "malicious": int((yb_all[orig_split_all == sp] == 1).sum())}
                    for sp, tag in ((0, "train"), (1, "val"), (2, "test"))
                },
            },
            "sampling": {
                "seed": args.seed,
                "rows": MS_TOTAL,
                "malicious": MS_PER_CLASS,
                "benign": MS_PER_CLASS,
                "method": ("uniform random sample without replacement from the pooled 99,475-row "
                           "shard: 25,000 of 34,887 TruePositive rows + 25,000 of 64,588 "
                           "BP/FP rows; rows shuffled with the seeded RNG"),
            },
            "split_method": ("incident-grouped: hash=(IncidentId*2654435761) mod 2^32; bucket=hash "
                             "mod 100; train <70, val 70..84, test >=85; every row of an incident "
                             "stays in the same split"),
            "split_counts": split_counts(y_ms, ms_split),
            "branch_a_inputs": "all zero (no hypervisor trap counters exist in GUIDE rows)",
            "adapter": {
                "fit_scope": "fitted on the sampled Microsoft train split only; val/test never used for fitting",
                "alert_burst_rate_us": {
                    "alerts_in_incident": ("count of rows sharing the same IncidentId over the full "
                                           "99,475-row shard (all three upstream splits); IncidentId 0 "
                                           "is a shared placeholder and is counted like any other value"),
                    "raw_us": "1_000_000 // alerts_in_incident (integer microseconds)",
                    "bucket": ("watchdog_ai_bucket_burst_us: 0->0; clamp to [1, 2^20]; round down "
                               "to nearest power of two"),
                },
                "tamper_flag_count": {
                    "fields": TAMPER_FIELDS,
                    "rule": "count of listed fields equal to 0 (missing/zero critical telemetry)",
                },
                "device_class_mismatch": {
                    "fields": DEVICE_FIELDS,
                    "rule": "count of listed fields equal to 0 (missing/zero device context)",
                },
                "entity_anomaly_score": {
                    "type": "smoothed categorical Naive Bayes logit mapped to 0..1000",
                    "fields": NB_FIELDS,
                    "alpha": ALPHA,
                    "class_probability": "(count(class,value)+alpha) / (N_class + alpha*(distinct_values_in_class+1))",
                    "logit": "sum over fields of log P(v|malicious) - log P(v|benign); no class-prior term",
                    "score": "round(1000 * sigmoid(logit)) clipped to 0..1000",
                    "train_oof": ("5-fold out-of-fold within the train split only; folds assigned by "
                                  "incident hash so one incident never spans folds"),
                    "val_test": "full-train NB model applied to val and test rows",
                },
            },
        },
        "qemu_trap_windows": {
            "trace_file": trace_path.name,
            "trace_sha256": sha256_file(trace_path),
            "capture": ("one real QEMU 10.2 TCG boot (-machine q35,kernel-irqchip=split -m 512 "
                        "-accel tcg -cpu EPYC,+svm -device intel-iommu,intremap=on -device edu, "
                        "OVMF 4M + GRUB-EFI) running the SENTINEL AMD SVM hypervisor with strict "
                        "VT-d v2; 15 ring records"),
            "trace_records": n_rec,
            "violation_rule": ("record is a violation if type in {1 NPF, 5 DMA fault, 7 CR0/CR4 "
                               "trap} or (type 2 MSR intercept with aux==1 write and gpa in "
                               "{0xC0000082 LSTAR, 0xC0000080 EFER}); probes (type 4) and VMMCALL "
                               "(type 3) are non-violations"),
            "window_rule": ("contiguous window of 1..4 ring records; malicious windows are cyclic "
                            "and anchored on a randomly chosen violation record; benign windows "
                            "are uniformly drawn from the 23 distinct contiguous non-violation "
                            "windows of length 1..4 in the capture"),
            "feature_rule": ("counters follow guest2_svm.S ring accumulation; alert_burst_rate_us = "
                             "log-bucket of the mean ACPI PM-timer delta (3,579,545 Hz) over timed "
                             "non-probe records in the window (0 if none); entity_anomaly_score = "
                             "min(1000, 100*npf_read + 100*npf_write + 150*lstar + 200*dma + "
                             "25*device_class_mismatch + 100*tamper_flag_count) exactly as "
                             "watchdog_ai_finalize_features(); device_class_mismatch counts probes "
                             "whose PCI base class is not 0x06/0x03/0x01"),
            "full_trace_parity_check": {
                "window": f"all {n_rec} records in order",
                "python_features": full_feats,
                "live_dom1_features": EXPECTED_LIVE_FULL_WINDOW,
                "match": True,
            },
            "bootstrap": {
                "seed": args.seed + 17,
                "rows": TRAP_TOTAL,
                "malicious": TRAP_PER_CLASS,
                "benign": TRAP_PER_CLASS,
                "distinct_malicious_windows_possible": len(mal_set),
                "distinct_benign_windows_possible": len(benign_windows),
                "method": ("sampled with replacement (bootstrap) from ONE 15-record QEMU capture; "
                           "this is NOT 25,000 independent hardware events"),
            },
            "split_method": ("stratified per class: 8,750 train / 1,875 val / 1,875 test for "
                             "malicious and for benign windows (seeded permutation)"),
            "split_counts": {
                "train": {"rows": int((source == 1) [split == 0].sum()),
                          "malicious": int(((source == 1) & (split == 0) & (y == 1)).sum()),
                          "benign": int(((source == 1) & (split == 0) & (y == 0)).sum())},
                "val": {"rows": int(((source == 1) & (split == 1)).sum()),
                        "malicious": int(((source == 1) & (split == 1) & (y == 1)).sum()),
                        "benign": int(((source == 1) & (split == 1) & (y == 0)).sum())},
                "test": {"rows": int(((source == 1) & (split == 2)).sum()),
                         "malicious": int(((source == 1) & (split == 2) & (y == 1)).sum()),
                         "benign": int(((source == 1) & (split == 2) & (y == 0)).sum())},
            },
        },
        "promoted": False,
        "honest_limits": [
            "Microsoft rows come from a third-party preprocessed GUIDE shard (frequency-encoded categoricals, label-encoded IDs), not raw GUIDE; the 44-column slice was reduced by a deterministic adapter to the 4 Branch B inputs.",
            "Branch A inputs are all zero for Microsoft rows: the model never sees GUIDE rows with hardware-trap counters.",
            "entity_anomaly_score for GUIDE rows is an out-of-fold (train) or train-fitted (val/test) Naive-Bayes projection of GUIDE columns, not a live OS telemetry sensor; val/test scores may be optimistic relative to a deployment on unseen distributions.",
            f"Ring -1 trap rows are 25,000 bootstrapped windows drawn from ONE 15-record QEMU TCG capture ({len(mal_set)} distinct malicious and {len(benign_windows)} distinct benign windows), not independent hardware events; QEMU TCG timing is synthetic.",
            "The GUIDE shard has mixed-label incidents and uses TP vs BP+FP as the binary target; reported accuracy on this shard is far below 98.5% and must not be presented as meeting that target.",
            "Dataset is for research/defensive evaluation only; not promoted to production policy. Deterministic VT-d/SPTM/Dom1 device policy remain authoritative.",
        ],
    }
    meta_path = Path(args.meta)
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"[ok] wrote {out_path} ({out_path.stat().st_size} bytes) sha256={out_sha}")
    print(f"[ok] wrote {meta_path}")
    print(f"[split] combined: {json.dumps(meta['combined_split_counts'])}")
    print(f"[split] guide:    {json.dumps(meta['microsoft_guide']['split_counts'])}")
    print(f"[split] traps:    {json.dumps(meta['qemu_trap_windows']['split_counts'])}")
    print(f"[done] {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
