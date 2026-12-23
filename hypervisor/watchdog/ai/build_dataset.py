#!/usr/bin/env python3
"""Build the SENTINEL Dom1 watchdog dataset (100,000 rows, 10 features).

Three real, pinned sources (no fabricated rows):

  A. Microsoft GUIDE Security Incident Prediction slice (64,132 rows):
     unauthenticated preprocessed CSV shard from the public GitHub repo
     malakfaour/SOC-Intelligence pinned at commit
     9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a (data/processed/v1/X_*.csv and
     y_*.csv, 99,475 rows total).  Upstream label map TP->2, BP->1, FP->0;
     binary label: TruePositive(2) = malicious/incident (1), BP+FP = benign (0).
     Sample 26,632 of 34,887 TP rows + 37,500 of 64,588 BP/FP rows without
     replacement and split by IncidentId hash (70/15/15; same incident never
     crosses splits).  Branch A inputs are zero (GUIDE has no hypervisor traps).
     Branch B inputs come from deterministic adapters fitted on the sampled
     train split only: alert burst bucket, zero-field tamper flags, zero-field
     device-context mismatches, smoothed Naive-Bayes entity anomaly score,
     8-bit MITRE/category rarity proxy flags, and a 0..1000 severity/grade rank.

  B. Pinned Microsoft BIG 2015 / PE malware telemetry shard (10,868 rows):
     three small unauthenticated public CSVs (8.47 MB total, <=10 MB) from
     shreyansh26/Malware-Classification-Project pinned at commit
     ae467d3c5073c3090ad6e8f408ee103fcb7f19a4: trainLabels.csv,
     byte_meta_data.csv and byte_img2.csv (10,868 malicious PE files, class
     1..9).  The 500 GB raw BIG 2015 archive is never downloaded.  All rows are
     malicious (label 1); Branch A is zero.  Branch B features are derived
     deterministically from the real byte histogram / file size / offset:
     histogram entropy, max-bin fraction, nonzero bins, file size, file offset.
     All thresholds/ranks are fitted on the BIG train split (Id-string hash
     70/15/15) only.

  C. Ring -1 hardware trap windows (25,000 rows):
     bootstrapped with replacement from ONE real QEMU TCG capture of the
     SENTINEL AMD SVM hypervisor with AMD-Vi + CTRR + guest AV .text protection
     (watchdog/ai/data/qemu_ring_trace.txt, 36 records: 14 CTRR audit records,
     8 PCI probes, 4 AMD-Vi DMA faults, VMMCALL, LSTAR/EFER WRMSR traps,
     CR0/CR4 traps, R+X payload NPF write, guest AV .text NPF write, Dom1
     AI_PRIVATE read, hidden HV RAM read, guest-PT write).  12,500 windows
     contain >=1 violation (malicious); 12,500 contain none (benign).  Features
     are computed with the exact rules used by watchdog_ai_finalize_features()
     and the guest2_svm.S ring consumer.

Composition: 37,500 malicious (26,632 GUIDE TP + 10,868 BIG + 12,500 trap) and
37,500 benign (37,500 GUIDE BP/FP + 12,500 trap) = 75,000 real-telemetry rows,
plus 25,000 trap windows = 100,000 rows, balanced 50,000/50,000.

Every remote file is pinned by size/SHA-256; fetch failures or hash mismatches
abort without writing a dataset.

Outputs:
  data/telemetry.npz      X [100000,10] int32, y/source/split int8
  data/dataset-meta.json  SHA-256s, provenance, adapter spec, split counts, limits
"""

import argparse
import csv
import hashlib
import io
import json
import math
import re
import time
import urllib.parse
import urllib.request
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import numpy as np

# ------------------------------------------------------------------ GUIDE pins
REPO = "malakfaour/SOC-Intelligence"
COMMIT = "9fd1cdac17152fe0048fcc68c1d9c53d5c7b892a"
RAW_BASE = f"https://raw.githubusercontent.com/{REPO}/{COMMIT}/data/processed/v1"
UPSTREAM_DOC = f"https://github.com/{REPO}/blob/{COMMIT}/PREPROCESSING_IMPLEMENTATION.md"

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

# --------------------------------------------------------------- BIG 2015 pins
BIG_REPO = "shreyansh26/Malware-Classification-Project"
BIG_COMMIT = "ae467d3c5073c3090ad6e8f408ee103fcb7f19a4"
BIG_RAW_BASE = f"https://raw.githubusercontent.com/{BIG_REPO}/{BIG_COMMIT}/"
BIG_SOURCE_FILES = {
    "trainLabels.csv": {
        "path": "sample_data/trainLabels.csv", "bytes": 271713, "rows": 10868,
        "sha256": "ccb330dd5005a5d675f63952a3c146811a0ebf3dc19d567df0ae75e182c7b2c2"},
    "byte_meta_data.csv": {
        "path": "Actual Dataset Files/feature_csvs/train/byte_meta_data.csv",
        "bytes": 183009, "rows": 10868,
        "sha256": "7f27e3c6052c65823bffd2b9663b66147c8026f9dfa8fde1a3e9183d1131f535"},
    "byte_img2.csv": {
        "path": "Actual Dataset Files/feature_csvs/train/byte_img2.csv",
        "bytes": 8009169, "rows": 10868,
        "sha256": "4c96a1102f8a186e5fad09fd347e0ab5e031eacdc998492fffff924d0a4e60ce"},
}

GUIDE_TP_SAMPLE = 26632
GUIDE_BENIGN_SAMPLE = 37500
GUIDE_TOTAL = GUIDE_TP_SAMPLE + GUIDE_BENIGN_SAMPLE
BIG_TOTAL = 10868
TRAP_TOTAL = 25000
TRAP_PER_CLASS = 12500
TOTAL_ROWS = GUIDE_TOTAL + BIG_TOTAL + TRAP_TOTAL
ALPHA = 5.0
SEED = 2026
PM_HZ = 3579545  # ACPI PM timer frequency

FEATURE_NAMES = [
    "npf_read_faults", "npf_write_faults", "lstar_msr_writes", "dma_faults",
    "device_class_mismatch", "alert_burst_rate_us", "tamper_flag_count",
    "entity_anomaly_score", "mitre_tactic_flags", "severity_grade_score",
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
GUIDE_SEVERITY_FIELDS = ["SuspicionLevel", "LastVerdict", "ActionGranular", "MitreTechniques"]

# Live Dom1 feature vector for the full 36-record capture (guest2_svm.S +
# watchdog_ai_finalize_features on the same trace).
EXPECTED_LIVE_FULL_WINDOW = [2, 3, 1, 4, 4, 16384, 5, 1000, 255, 840]


def fail(msg):
    raise SystemExit(f"[FAIL] {msg}")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_verified(url, path, meta, label):
    """Return a local path whose bytes match pinned size/SHA-256, else fail."""
    if path.exists():
        if path.stat().st_size == meta["bytes"] and sha256_file(path) == meta["sha256"]:
            print(f"[cache] {label} sha256 OK")
            return path
        print(f"[cache] {label} present but does not match pinned hash; refetching")
    path.parent.mkdir(parents=True, exist_ok=True)
    print(f"[fetch] {url}")
    req = urllib.request.Request(url, headers={"User-Agent": "sentinel-dataset-builder/1.1"})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp:
            if resp.status != 200:
                fail(f"GET {url} returned HTTP {resp.status}")
            data = resp.read()
    except Exception as exc:  # noqa: BLE001 - explicit failure, never fabricate
        fail(f"could not fetch {url}: {exc}; refusing to fabricate rows")
    got = hashlib.sha256(data).hexdigest()
    if len(data) != meta["bytes"]:
        fail(f"{label}: size {len(data)} != pinned {meta['bytes']}")
    if got != meta["sha256"]:
        fail(f"{label}: sha256 {got} != pinned {meta['sha256']}")
    path.write_bytes(data)
    return path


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


def stable_str_bucket(s, salt=0):
    """Deterministic 0..99 bucket from an alphanumeric BIG 2015 Id string."""
    h = hashlib.sha256(f"{s}:{salt}".encode("utf-8")).digest()
    return int.from_bytes(h[:4], "little") % 100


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


def percentile_rank(sorted_train, values):
    """Fraction of train values <= each value (0..1)."""
    n = len(sorted_train)
    idx = np.searchsorted(sorted_train, values, side="right")
    return idx.astype(np.float64) / float(n)


def round_positive(x):
    return np.floor(x + 0.5).astype(np.int64)


# ------------------------------------------------------ deterministic adapters
def derive_mitre_from_counters(npf_read, npf_write, lstar, dma, class_mm,
                               burst, tamper):
    """Bit-for-bit mirror of watchdog_ai_finalize_features()."""
    m = 0
    if npf_read > 0:
        m |= 1 << 0
    if npf_write > 0:
        m |= 1 << 1
    if lstar > 0:
        m |= 1 << 2
    if dma > 0:
        m |= 1 << 3
    if class_mm > 0:
        m |= 1 << 4
    if burst > 0:
        m |= 1 << 5
    if tamper > 0:
        m |= 1 << 6
    if tamper >= 2:
        m |= 1 << 7
    return m


def derive_severity_from_counters(npf_read, npf_write, lstar, dma, class_mm,
                                  burst, tamper):
    """Bit-for-bit mirror of watchdog_ai_finalize_features()."""
    s = (20 * npf_read + 40 * npf_write + 50 * lstar + 80 * dma +
         10 * class_mm + 50 * tamper + (20 if burst > 0 else 0))
    return min(1000, s)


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
    if t in (1, 5, 7):  # NPF, DMA fault, CR0/CR4 tamper trap
        return True
    if t == 2 and rec["aux"] == 1 and rec["gpa"] in (0xC0000082, 0xC0000080):
        return True  # LSTAR / EFER WRMSR tamper trap
    return False


def window_features(records, start, length):
    """Compute the 10 Dom1 features for a cyclic contiguous window of records."""
    n = len(records)
    window = [records[(start + i) % n] for i in range(length)]
    npf_read = npf_write = lstar = dma = class_mm = tamper = 0
    gaps = []
    for rec in window:
        t, aux, gpa = rec["type"], rec["aux"], rec["gpa"]
        if t == 1:
            if aux & 2:
                npf_write += 1
                # guest2_svm.S also counts a write to the protected guest AV
                # .text DOM0_KERNEL_RX region (0x8B0000..0x8C0000) as tamper.
                if 0x8B0000 <= gpa < 0x8C0000:
                    tamper += 1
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
        # type 8 CTRR audit records are untimed and never counted as features.
        if t not in (4, 8) and rec["dt_ticks"] > 0:
            gaps.append(rec["dt_ticks"])
    if gaps:
        mean_ticks = sum(gaps) / len(gaps)
        burst = bucket_burst_us(int(round(mean_ticks * 1_000_000.0 / PM_HZ)))
    else:
        burst = 0
    entity = min(1000, 100 * npf_read + 100 * npf_write + 150 * lstar +
                 200 * dma + 25 * class_mm + 100 * tamper)
    mitre = derive_mitre_from_counters(npf_read, npf_write, lstar, dma, class_mm,
                                       burst, tamper)
    severity = derive_severity_from_counters(npf_read, npf_write, lstar, dma, class_mm,
                                             burst, tamper)
    label = 1 if any(is_violation(r) for r in window) else 0
    return [npf_read, npf_write, lstar, dma, class_mm, burst, tamper, entity,
            mitre, severity], label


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


def source_split_counts(y, split, source, sid):
    m = source == sid
    return split_counts(y[m], split[m])


def main():
    here = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cache-dir", default=str(here / "data" / ".cache" / f"guide-{COMMIT[:12]}"))
    ap.add_argument("--big-cache-dir", default=str(here / "data" / ".cache" / f"big-{BIG_COMMIT[:12]}"))
    ap.add_argument("--trace", default=str(here / "data" / "qemu_ring_trace.txt"))
    ap.add_argument("--out", default=str(here / "data" / "telemetry.npz"))
    ap.add_argument("--meta", default=str(here / "data" / "dataset-meta.json"))
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args()

    t0 = time.time()
    cache_dir = Path(args.cache_dir)
    big_cache_dir = Path(args.big_cache_dir)
    trace_path = Path(args.trace)

    # ------------------------------------------------------------ fetch GUIDE
    paths = {}
    urls = {}
    for name, meta in SOURCE_FILES.items():
        urls[name] = f"{RAW_BASE}/{name}"
        paths[name] = fetch_verified(urls[name], cache_dir / name, meta, name)

    # ----------------------------------------------------------- fetch BIG 2015
    big_paths = {}
    big_urls = {}
    for name, meta in BIG_SOURCE_FILES.items():
        big_urls[name] = BIG_RAW_BASE + urllib.parse.quote(meta["path"])
        big_paths[name] = fetch_verified(big_urls[name], big_cache_dir / name, meta, name)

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
    for name in set(TAMPER_FIELDS + DEVICE_FIELDS + NB_FIELDS + GUIDE_SEVERITY_FIELDS +
                    ["IncidentId", "MitreTechniques", "Category", "ThreatFamily",
                     "SuspicionLevel", "LastVerdict"]):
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

    # -------------------------------------------------- balanced GUIDE sample
    rng = np.random.default_rng(args.seed)
    tp_idx = np.where(yb_all == 1)[0]
    neg_idx = np.where(yb_all == 0)[0]
    if len(tp_idx) < GUIDE_TP_SAMPLE or len(neg_idx) < GUIDE_BENIGN_SAMPLE:
        fail("not enough GUIDE rows per class for the requested balanced sample")
    tp_sel = rng.choice(tp_idx, GUIDE_TP_SAMPLE, replace=False)
    neg_sel = rng.choice(neg_idx, GUIDE_BENIGN_SAMPLE, replace=False)
    ms_idx = np.concatenate([tp_sel, neg_sel])
    rng.shuffle(ms_idx)
    y_ms = yb_all[ms_idx].astype(np.int64)
    X_ms = X_all[ms_idx]
    inc_ms = inc_all[ms_idx]

    # incident-grouped split (~70/15/15)
    bucket = (stable_u32(inc_ms) % np.uint64(100)).astype(np.int64)
    ms_split = np.where(bucket < 70, 0, np.where(bucket < 85, 1, 2)).astype(np.int8)

    # GUIDE Branch B adapter: burst bucket, tamper flags, device mismatch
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
        fail("empty GUIDE train split")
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
    print(f"[guide] NB OOF + full-train scoring done in {time.time() - t_nb:.1f}s")

    # GUIDE mitre_tactic_flags + severity_grade_score: fit thresholds/ranks on
    # the sampled train split only.
    gtr = ms_split == 0
    if not gtr.any():
        fail("empty GUIDE train split for mitre/severity adapter")
    mitre_v = X_ms[:, col["MitreTechniques"]]
    cat_v = X_ms[:, col["Category"]]
    threat_v = X_ms[:, col["ThreatFamily"]]
    susp_v = X_ms[:, col["SuspicionLevel"]]
    verdict_v = X_ms[:, col["LastVerdict"]]
    guide_thr = {
        "mitre_q25": float(np.quantile(mitre_v[gtr], 0.25)),
        "mitre_q75": float(np.quantile(mitre_v[gtr], 0.75)),
        "category_q25": float(np.quantile(cat_v[gtr], 0.25)),
        "category_q75": float(np.quantile(cat_v[gtr], 0.75)),
        "threatfamily_q99": float(np.quantile(threat_v[gtr], 0.99)),
        "suspicion_q25": float(np.quantile(susp_v[gtr], 0.25)),
        "suspicion_q75": float(np.quantile(susp_v[gtr], 0.75)),
        "lastverdict_q25": float(np.quantile(verdict_v[gtr], 0.25)),
    }
    flags_ms = np.zeros(len(ms_idx), dtype=np.int64)
    flags_ms |= (mitre_v <= guide_thr["mitre_q25"]).astype(np.int64) << 0
    flags_ms |= (mitre_v >= guide_thr["mitre_q75"]).astype(np.int64) << 1
    flags_ms |= (cat_v <= guide_thr["category_q25"]).astype(np.int64) << 2
    flags_ms |= (cat_v >= guide_thr["category_q75"]).astype(np.int64) << 3
    flags_ms |= (threat_v < guide_thr["threatfamily_q99"]).astype(np.int64) << 4
    flags_ms |= (susp_v <= guide_thr["suspicion_q25"]).astype(np.int64) << 5
    flags_ms |= (susp_v >= guide_thr["suspicion_q75"]).astype(np.int64) << 6
    flags_ms |= (verdict_v <= guide_thr["lastverdict_q25"]).astype(np.int64) << 7

    # severity/grade: mean train-empirical rarity (fraction of train rows with a
    # strictly larger frequency-encoded value) over four fields, mapped to 0..1000.
    severity_ranks = []
    guide_severity_sorted = {}
    for field in GUIDE_SEVERITY_FIELDS:
        vals = X_ms[:, col[field]]
        sorted_train = np.sort(vals[gtr])
        guide_severity_sorted[field] = sorted_train
        # fraction strictly greater = 1 - fraction <= value
        rarity = 1.0 - percentile_rank(sorted_train, vals)
        severity_ranks.append(rarity)
    severity_ms = np.clip(round_positive(np.mean(severity_ranks, axis=0) * 1000.0), 0, 1000)

    ms_feats = np.zeros((GUIDE_TOTAL, 10), dtype=np.int64)
    ms_feats[:, 4] = devmm_ms
    ms_feats[:, 5] = burst_ms
    ms_feats[:, 6] = tamper_ms
    ms_feats[:, 7] = entity_ms
    ms_feats[:, 8] = flags_ms
    ms_feats[:, 9] = severity_ms
    print(f"[guide] sampled TP={GUIDE_TP_SAMPLE} benign={GUIDE_BENIGN_SAMPLE} total={GUIDE_TOTAL}; "
          f"mitre flags unique={len(np.unique(flags_ms))}, severity range="
          f"[{int(severity_ms.min())},{int(severity_ms.max())}]")

    # -------------------------------------------------------- load BIG 2015
    with open(big_paths["trainLabels.csv"], newline="") as fh:
        rd = csv.DictReader(fh)
        lab_rows = list(rd)
    if len(lab_rows) != BIG_TOTAL or rd.fieldnames != ["Id", "Class"]:
        fail(f"trainLabels.csv: unexpected rows/header ({len(lab_rows)}, {rd.fieldnames})")
    big_ids = [r["Id"] for r in lab_rows]
    big_class = np.array([int(r["Class"]) for r in lab_rows], dtype=np.int64)
    if not np.isin(big_class, np.arange(1, 10)).all():
        fail("trainLabels.csv: class outside 1..9")
    if len(set(big_ids)) != BIG_TOTAL:
        fail("trainLabels.csv: duplicate Id strings")

    with open(big_paths["byte_meta_data.csv"], newline="") as fh:
        rd = csv.reader(fh)
        meta_hdr = next(rd)
        if meta_hdr != ["byte_filesize", "byte_offset"]:
            fail(f"byte_meta_data.csv: unexpected header {meta_hdr}")
        meta_rows = [[int(r[0]), int(r[1])] for r in rd if r]
    if len(meta_rows) != BIG_TOTAL:
        fail(f"byte_meta_data.csv: {len(meta_rows)} rows != {BIG_TOTAL}")
    big_meta = np.asarray(meta_rows, dtype=np.int64)
    big_sizes = big_meta[:, 0].astype(np.float64)
    big_offsets = big_meta[:, 1].astype(np.float64)

    with open(big_paths["byte_img2.csv"], newline="") as fh:
        rd = csv.reader(fh)
        img_hdr = next(rd)
        if len(img_hdr) != 108 or img_hdr[0] != "byte_Img2_0" or img_hdr[-1] != "byte_Img2_107":
            fail(f"byte_img2.csv: unexpected header ({len(img_hdr)} columns)")
        img_rows = []
        for r in rd:
            if not r:
                continue
            if len(r) != 108:
                fail(f"byte_img2.csv: row has {len(r)} columns != 108")
            img_rows.append([float(v) for v in r])
    if len(img_rows) != BIG_TOTAL:
        fail(f"byte_img2.csv: {len(img_rows)} rows != {BIG_TOTAL}")
    big_img = np.asarray(img_rows, dtype=np.float64)
    big_sum = big_img.sum(axis=1)
    if (big_sum <= 0).any():
        fail("byte_img2.csv: non-positive histogram row sum")
    big_p = big_img / big_sum[:, None]
    big_entropy = -np.sum(np.where(big_p > 0, big_p * np.log2(np.maximum(big_p, 1e-300)), 0.0), axis=1)
    big_entropy_norm = big_entropy / 8.0
    big_maxfrac = big_img.max(axis=1) / big_sum
    big_nz = (big_img > 0).sum(axis=1).astype(np.float64)
    big_log_size = np.log2(big_sizes + 1.0)
    big_log_off = np.log2(big_offsets + 1.0)
    big_nz_frac = big_nz / 108.0

    big_bucket = np.array([stable_str_bucket(s) for s in big_ids], dtype=np.int64)
    big_split = np.where(big_bucket < 70, 0, np.where(big_bucket < 85, 1, 2)).astype(np.int8)
    btr = big_split == 0
    if not btr.any() or not (big_split == 1).any() or not (big_split == 2).any():
        fail("BIG 2015 split is empty")

    big_thr = {
        "entropy_bits_q25": float(np.quantile(big_entropy[btr], 0.25)),
        "entropy_bits_q75": float(np.quantile(big_entropy[btr], 0.75)),
        "maxfrac_q25": float(np.quantile(big_maxfrac[btr], 0.25)),
        "maxfrac_q75": float(np.quantile(big_maxfrac[btr], 0.75)),
        "nonzero_bins_q25": float(np.quantile(big_nz[btr], 0.25)),
        "nonzero_bins_q75": float(np.quantile(big_nz[btr], 0.75)),
        "log2_filesize_q75": float(np.quantile(big_log_size[btr], 0.75)),
        "log2_offset_q75": float(np.quantile(big_log_off[btr], 0.75)),
    }
    bflags = np.zeros(BIG_TOTAL, dtype=np.int64)
    bflags |= (big_entropy <= big_thr["entropy_bits_q25"]).astype(np.int64) << 0
    bflags |= (big_entropy >= big_thr["entropy_bits_q75"]).astype(np.int64) << 1
    bflags |= (big_maxfrac >= big_thr["maxfrac_q75"]).astype(np.int64) << 2
    bflags |= (big_maxfrac <= big_thr["maxfrac_q25"]).astype(np.int64) << 3
    bflags |= (big_nz >= big_thr["nonzero_bins_q75"]).astype(np.int64) << 4
    bflags |= (big_nz <= big_thr["nonzero_bins_q25"]).astype(np.int64) << 5
    bflags |= (big_log_size >= big_thr["log2_filesize_q75"]).astype(np.int64) << 6
    bflags |= (big_log_off >= big_thr["log2_offset_q75"]).astype(np.int64) << 7

    # severity/grade: train-empirical percentile ranks of entropy, histogram
    # flatness (1-maxfrac), nonzero bins, and log2 file size -> 0..1000.
    big_sev_parts = []
    for vals in (big_entropy, 1.0 - big_maxfrac, big_nz, big_log_size):
        srt = np.sort(vals[btr])
        big_sev_parts.append(percentile_rank(srt, vals))
    bsev = np.clip(round_positive(np.mean(big_sev_parts, axis=0) * 1000.0), 0, 1000)

    # entity anomaly: mean absolute train z-score over five derived signals,
    # mapped through 1000*(1-exp(-anomaly)) -> 0..1000.
    big_z_feats = np.stack([big_entropy, big_maxfrac, big_nz_frac, big_log_size, big_log_off], axis=1)
    big_mean = big_z_feats[btr].mean(axis=0)
    big_std = np.maximum(big_z_feats[btr].std(axis=0), 1e-6)
    big_z = np.abs((big_z_feats - big_mean[None, :]) / big_std[None, :]).mean(axis=1)
    bentity = np.clip(round_positive(1000.0 * (1.0 - np.exp(-big_z))), 0, 1000)

    # absolute protection indicators (fixed thresholds, no train fitting)
    btamper = (
        (big_sizes < 65536.0).astype(np.int64)
        + (big_sizes >= 4.0 * 1024.0 * 1024.0).astype(np.int64)
        + (big_offsets == 0.0).astype(np.int64)
        + (big_offsets >= 16.0 * 1024.0 * 1024.0).astype(np.int64)
        + (big_entropy < 1.0).astype(np.int64)
        + (big_entropy > 6.0).astype(np.int64)
        + (big_nz < 108.0).astype(np.int64)
    )
    # metadata/histogram invariant mismatches (fixed thresholds)
    bdevmm = (
        ((big_meta[:, 0] & 0xFFF) != 0).astype(np.int64)
        + ((big_meta[:, 1] & 0xFFF) != 0).astype(np.int64)
        + (big_offsets > big_sizes).astype(np.int64)
        + (big_maxfrac >= 0.5).astype(np.int64)
        + (big_nz < 64.0).astype(np.int64)
    )
    braw_us = np.maximum(1, big_meta[:, 0] // 1024)
    bburst = np.array([bucket_burst_us(int(v)) for v in braw_us.tolist()], dtype=np.int64)

    big_feats = np.zeros((BIG_TOTAL, 10), dtype=np.int64)
    big_feats[:, 4] = bdevmm
    big_feats[:, 5] = bburst
    big_feats[:, 6] = btamper
    big_feats[:, 7] = bentity
    big_feats[:, 8] = bflags
    big_feats[:, 9] = bsev
    big_y = np.ones(BIG_TOTAL, dtype=np.int64)
    print(f"[big2015] {BIG_TOTAL} malicious PE rows; splits="
          f"{[int((big_split == s).sum()) for s in (0, 1, 2)]}; "
          f"entropy=[{big_entropy.min():.4f},{big_entropy.max():.4f}] "
          f"mitre unique={len(np.unique(bflags))} severity=[{int(bsev.min())},{int(bsev.max())}]")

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
    mal_set = set()
    for anchor in viol_idx:
        for length in range(1, 5):
            for off in range(length):
                mal_set.add(((anchor - off) % n_rec, length))
    print(f"[trace] violations={len(viol_idx)} benign_runs={len(runs)} "
          f"distinct_benign_windows={len(benign_windows)} distinct_malicious_windows={len(mal_set)}")

    rng_t = np.random.default_rng(args.seed + 17)
    mal_feats = np.zeros((TRAP_PER_CLASS, 10), dtype=np.int64)
    mal_split = np.zeros(TRAP_PER_CLASS, dtype=np.int8)
    for k in range(TRAP_PER_CLASS):
        anchor = viol_idx[int(rng_t.integers(0, len(viol_idx)))]
        length = int(rng_t.integers(1, 5))
        off = int(rng_t.integers(0, length))
        feats, label = window_features(records, (anchor - off) % n_rec, length)
        if label != 1:
            fail("malicious window without violation")
        mal_feats[k] = feats
    ben_feats = np.zeros((TRAP_PER_CLASS, 10), dtype=np.int64)
    ben_split = np.zeros(TRAP_PER_CLASS, dtype=np.int8)
    for k in range(TRAP_PER_CLASS):
        start, length = benign_windows[int(rng_t.integers(0, len(benign_windows)))]
        feats, label = window_features(records, start, length)
        if label != 0:
            fail("benign window contains violation")
        ben_feats[k] = feats
    for perm, sp in ((rng_t.permutation(TRAP_PER_CLASS), mal_split),
                     (rng_t.permutation(TRAP_PER_CLASS), ben_split)):
        sp[perm[:8750]] = 0
        sp[perm[8750:10625]] = 1
        sp[perm[10625:]] = 2

    # -------------------------------------------------------------- combine
    X = np.zeros((TOTAL_ROWS, 10), dtype=np.int32)
    y = np.zeros(TOTAL_ROWS, dtype=np.int8)
    source = np.zeros(TOTAL_ROWS, dtype=np.int8)
    split = np.zeros(TOTAL_ROWS, dtype=np.int8)
    o_guide = 0
    o_big = o_guide + GUIDE_TOTAL
    o_tmal = o_big + BIG_TOTAL
    o_tben = o_tmal + TRAP_PER_CLASS

    X[o_guide:o_big] = ms_feats.astype(np.int32)
    y[o_guide:o_big] = y_ms.astype(np.int8)
    source[o_guide:o_big] = 0
    split[o_guide:o_big] = ms_split

    X[o_big:o_tmal] = big_feats.astype(np.int32)
    y[o_big:o_tmal] = big_y.astype(np.int8)
    source[o_big:o_tmal] = 2
    split[o_big:o_tmal] = big_split

    X[o_tmal:o_tben] = mal_feats.astype(np.int32)
    y[o_tmal:o_tben] = 1
    source[o_tmal:o_tben] = 1
    split[o_tmal:o_tben] = mal_split

    X[o_tben:] = ben_feats.astype(np.int32)
    y[o_tben:] = 0
    source[o_tben:] = 1
    split[o_tben:] = ben_split

    if X.shape != (TOTAL_ROWS, 10):
        fail(f"combined dataset shape {X.shape} != ({TOTAL_ROWS}, 10)")
    if int((y == 1).sum()) != 50000 or int((y == 0).sum()) != 50000:
        fail(f"combined dataset not balanced 50k/50k: mal={int((y == 1).sum())} ben={int((y == 0).sum())}")
    if (X < 0).any():
        fail("negative feature values")
    if int(X[:, 8].max()) > 255 or int(X[:, 9].max()) > 1000:
        fail("derived mitre/severity feature out of range")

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
        "rows": TOTAL_ROWS,
        "features": FEATURE_NAMES,
        "arrays": {
            "X": "[100000,10] int32 feature matrix in `features` order",
            "y": "[100000] int8 binary label (1 malicious/incident, 0 benign)",
            "source": "[100000] int8 0 = Microsoft GUIDE adapter row, 1 = QEMU Ring -1 trap window, 2 = Microsoft BIG 2015 PE telemetry row",
            "split": "[100000] int8 0 = train, 1 = val, 2 = test",
        },
        "label_rule": ("1 = confirmed malicious/incident (GUIDE TruePositive, any BIG 2015 PE row, "
                       "or Ring -1 trap window containing >=1 violation); 0 = benign (GUIDE "
                       "BenignPositive/FalsePositive or trap window containing no violation)"),
        "combined_split_counts": split_counts(y, split),
        "source_counts": {
            "microsoft_guide": int((source == 0).sum()),
            "qemu_trap_windows": int((source == 1).sum()),
            "microsoft_big_2015": int((source == 2).sum()),
        },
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
                "rows": GUIDE_TOTAL,
                "malicious": GUIDE_TP_SAMPLE,
                "benign": GUIDE_BENIGN_SAMPLE,
                "method": ("uniform random sample without replacement from the pooled 99,475-row "
                           "shard: 26,632 of 34,887 TruePositive rows + 37,500 of 64,588 "
                           "BP/FP rows; rows shuffled with the seeded RNG"),
            },
            "split_method": ("incident-grouped: hash=(IncidentId*2654435761) mod 2^32; bucket=hash "
                             "mod 100; train <70, val 70..84, test >=85; every row of an incident "
                             "stays in the same split"),
            "split_counts": source_split_counts(y, split, source, 0),
            "branch_a_inputs": "all zero (no hypervisor trap counters exist in GUIDE rows)",
            "adapter": {
                "fit_scope": "fitted on the sampled GUIDE train split only; val/test never used for fitting",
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
                "mitre_tactic_flags": {
                    "type": "8 deterministic rarity proxy bits fitted on the GUIDE train split only",
                    "bits": {
                        "bit0": "MitreTechniques <= train q25 (rare technique)",
                        "bit1": "MitreTechniques >= train q75 (common technique)",
                        "bit2": "Category <= train q25 (rare category)",
                        "bit3": "Category >= train q75 (common category)",
                        "bit4": "ThreatFamily < train q99 (non-default family)",
                        "bit5": "SuspicionLevel <= train q25 (rare suspicion level)",
                        "bit6": "SuspicionLevel >= train q75 (common suspicion level)",
                        "bit7": "LastVerdict <= train q25 (rare verdict)",
                    },
                    "train_thresholds": guide_thr,
                    "note": "proxy flags for model input, not authoritative MITRE ATT&CK labels",
                },
                "severity_grade_score": {
                    "type": "train-empirical rarity rank mapped to 0..1000",
                    "fields": GUIDE_SEVERITY_FIELDS,
                    "rule": ("for each field: rarity = fraction of train rows with a strictly larger "
                             "frequency-encoded value; score = round(1000 * mean(rarity over the 4 "
                             "fields)) clipped to 0..1000"),
                    "note": "deterministic severity/grade proxy, not a vendor alert-severity label",
                },
            },
        },
        "microsoft_big_2015": {
            "repo": BIG_REPO,
            "pinned_commit": BIG_COMMIT,
            "upstream_dataset": ("tiny public shard of the Microsoft BIG 2015 / PE malware telemetry "
                                 "feature CSVs (trainLabels.csv, byte_meta_data.csv, byte_img2.csv; "
                                 "8.47 MB total, <=10 MB); the 500 GB raw archive is never downloaded"),
            "source_files": [
                {"name": name, "url": big_urls[name], "bytes": BIG_SOURCE_FILES[name]["bytes"],
                 "rows": BIG_SOURCE_FILES[name]["rows"], "sha256": BIG_SOURCE_FILES[name]["sha256"]}
                for name in BIG_SOURCE_FILES
            ],
            "shard_totals": {
                "rows": int(BIG_TOTAL),
                "classes_1_to_9": {str(c): int((big_class == c).sum()) for c in range(1, 10)},
                "all_malicious": True,
                "byte_img2_columns": 108,
            },
            "split_method": ("Id-string hash: sha256('<Id>:0') first 4 bytes little-endian mod 100; "
                             "train <70, val 70..84, test >=85"),
            "split_counts": source_split_counts(y, split, source, 2),
            "branch_a_inputs": "all zero (BIG shard has no hypervisor trap counters)",
            "adapter": {
                "fit_scope": "thresholds/ranks/z-score statistics fitted on the BIG train split only",
                "derived_signals": {
                    "entropy_bits": "Shannon entropy (log2) of the 108-bin byte histogram",
                    "maxfrac": "max(bin)/sum(bins)",
                    "nonzero_bins": "count of histogram bins > 0 (0..108)",
                    "log2_filesize": "log2(byte_filesize + 1)",
                    "log2_offset": "log2(byte_offset + 1)",
                },
                "alert_burst_rate_us": {
                    "raw_us": "max(1, byte_filesize // 1024)",
                    "bucket": "watchdog_ai_bucket_burst_us",
                    "note": "proxy burst rate derived from real PE file size, not live timing",
                },
                "tamper_flag_count": {
                    "rule": ("sum of absolute indicators: filesize<64 KiB, filesize>=4 MiB, "
                             "offset==0, offset>=16 MiB, entropy<1.0, entropy>6.0, nonzero_bins<108"),
                },
                "device_class_mismatch": {
                    "rule": ("sum of metadata/histogram invariants: filesize not 4 KiB aligned, "
                             "offset not 4 KiB aligned, offset>filesize, maxfrac>=0.5, nonzero_bins<64"),
                },
                "entity_anomaly_score": {
                    "type": "mean absolute train z-score over [entropy, maxfrac, nonzero_bins/108, log2_filesize, log2_offset]",
                    "map": "round(1000 * (1 - exp(-mean_abs_z))) clipped to 0..1000",
                    "train_mean": [float(v) for v in big_mean],
                    "train_std": [float(v) for v in big_std],
                },
                "mitre_tactic_flags": {
                    "type": "8 deterministic distribution proxy bits fitted on the BIG train split only",
                    "bits": {
                        "bit0": "entropy <= train q25",
                        "bit1": "entropy >= train q75",
                        "bit2": "maxfrac >= train q75",
                        "bit3": "maxfrac <= train q25",
                        "bit4": "nonzero_bins >= train q75",
                        "bit5": "nonzero_bins <= train q25",
                        "bit6": "log2_filesize >= train q75",
                        "bit7": "log2_offset >= train q75",
                    },
                    "train_thresholds": big_thr,
                    "note": "proxy flags for model input; BIG shard has no MITRE labels",
                },
                "severity_grade_score": {
                    "type": "train-empirical percentile rank mapped to 0..1000",
                    "fields": ["entropy_bits", "1-maxfrac", "nonzero_bins", "log2_filesize"],
                    "rule": "round(1000 * mean(percentile rank of each field)) clipped to 0..1000",
                    "note": "deterministic PE-suspicion grade proxy, not an alert severity label",
                },
            },
        },
        "qemu_trap_windows": {
            "trace_file": trace_path.name,
            "trace_sha256": sha256_file(trace_path),
            "capture": ("one real QEMU 10.2 TCG USB boot (-machine q35,kernel-irqchip=split -m 512 "
                        "-accel tcg -cpu EPYC,+svm -device qemu-xhci -device usb-storage "
                        "-device amd-iommu,dma-remap=on -device edu, OVMF 4M + GRUB-EFI standalone "
                        "from dist/sentinel-amd-usb.img) running the SENTINEL AMD SVM hypervisor with "
                        "CTRR, guest AV .text protection, SPTM v2 and strict AMD-Vi; 36 ring records"),
            "trace_records": n_rec,
            "violation_rule": ("record is a violation if type in {1 NPF, 5 DMA fault, 7 CR0/CR4 "
                               "trap} or (type 2 MSR intercept with aux==1 write and gpa in "
                               "{0xC0000082 LSTAR, 0xC0000080 EFER}); probes (type 4), VMMCALL "
                               "(type 3) and CTRR audit records (type 8) are non-violations"),
            "window_rule": ("contiguous window of 1..4 ring records; malicious windows are cyclic "
                            "and anchored on a randomly chosen violation record; benign windows "
                            "are uniformly drawn from the distinct contiguous non-violation "
                            "windows of length 1..4 in the capture"),
            "feature_rule": ("counters follow guest2_svm.S ring accumulation (type 8 CTRR audit "
                             "records ignored); alert_burst_rate_us = log-bucket of the mean ACPI "
                             "PM-timer delta (3,579,545 Hz) over timed non-probe/non-audit records "
                             "in the window (0 if none); entity_anomaly_score = min(1000, "
                             "100*npf_read + 100*npf_write + 150*lstar + 200*dma + "
                             "25*device_class_mismatch + 100*tamper_flag_count); "
                             "mitre_tactic_flags = 8 proxy bits from the same counters; "
                             "severity_grade_score = min(1000, 20*npf_read + 40*npf_write + "
                             "50*lstar + 80*dma + 10*device_class_mismatch + 50*tamper_flag_count "
                             "+ 20*(burst>0)) -- all exactly as watchdog_ai_finalize_features()"),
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
                "method": ("sampled with replacement (bootstrap) from ONE 36-record QEMU capture; "
                           "this is NOT 25,000 independent hardware events"),
            },
            "split_method": ("stratified per class: 8,750 train / 1,875 val / 1,875 test for "
                             "malicious and for benign windows (seeded permutation)"),
            "split_counts": source_split_counts(y, split, source, 1),
        },
        "promoted": False,
        "honest_limits": [
            "Microsoft GUIDE rows come from a third-party preprocessed GUIDE shard (frequency-encoded categoricals, label-encoded IDs), not raw GUIDE; the 44-column slice was reduced by deterministic adapters to the 6 Branch B inputs.",
            "Microsoft BIG 2015 rows come from a tiny pinned public CSV shard (10,868 rows, 8.47 MB) of the PE byte-histogram/feature files, not the 500 GB raw archive and not the full EMBER feature set; the shard has no benign PE rows and no native MITRE or alert-severity labels.",
            "GUIDE/BIG mitre_tactic_flags and severity_grade_score are deterministic heuristic proxies fitted on each source's train split; they are not authoritative MITRE ATT&CK labels or vendor alert grades.",
            "Branch A inputs are all zero for GUIDE and BIG rows: the model never sees real-telemetry rows with hardware-trap counters.",
            "entity_anomaly_score for GUIDE rows is an out-of-fold (train) or train-fitted (val/test) Naive-Bayes projection of GUIDE columns, not a live OS telemetry sensor; val/test scores may be optimistic relative to a deployment on unseen distributions.",
            f"Ring -1 trap rows are 25,000 bootstrapped windows drawn from ONE {n_rec}-record QEMU TCG capture ({len(mal_set)} distinct malicious and {len(benign_windows)} distinct benign windows), not independent hardware events; QEMU TCG timing is synthetic.",
            "The GUIDE shard has mixed-label incidents and uses TP vs BP+FP as the binary target; real GUIDE accuracy is far below the >=95% accuracy target and must not be presented as meeting that target.",
            "Dataset is for research/defensive evaluation only; not promoted to production policy. Deterministic VT-d/AMD-Vi/SPTM/Dom1 device policy remain authoritative.",
        ],
    }
    meta_path = Path(args.meta)
    meta_path.write_text(json.dumps(meta, indent=2) + "\n", encoding="utf-8")

    print(f"[ok] wrote {out_path} ({out_path.stat().st_size} bytes) sha256={out_sha}")
    print(f"[ok] wrote {meta_path}")
    print(f"[split] combined: {json.dumps(meta['combined_split_counts'])}")
    print(f"[split] guide:    {json.dumps(meta['microsoft_guide']['split_counts'])}")
    print(f"[split] big:      {json.dumps(meta['microsoft_big_2015']['split_counts'])}")
    print(f"[split] traps:    {json.dumps(meta['qemu_trap_windows']['split_counts'])}")
    print(f"[done] {time.time() - t0:.1f}s")


if __name__ == "__main__":
    main()
