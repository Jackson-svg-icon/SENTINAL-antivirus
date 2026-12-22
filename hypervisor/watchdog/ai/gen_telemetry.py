#!/usr/bin/env python3
"""Generate a balanced 200,000-row synthetic hypervisor telemetry dataset
for Part 3 (Dom1 tiny AI anomaly scorer).

Features (6, integer-valued, matched to what Dom1 can extract from trap_ring):
  0: npf_read_faults        - EPT/NPT read violations against hidden HV RAM
  1: npf_write_faults       - EPT/NPT write violations against locked R+X code
  2: lstar_msr_writes       - intercepted WRMSR attempts to IA32_LSTAR
  3: dma_faults             - VT-d/IOMMU DMA fault count in window
  4: device_class_mismatch  - count of probed PCI devices quarantined by policy
  5: burst_rate_us          - mean inter-trap interval in microseconds (lower = faster burst)

Labels:
  0 = benign
  1 = malicious / anomalous

Deterministic policy checks in Dom1 always stay authoritative over this score;
the model only produces an advisory risk score / anomaly flag.

This dataset is SYNTHETIC. It is used to validate the integer inference path
and to bootstrap the model, but the model is not promoted for real scoring
until train_real.py passes the real-data gate (>=30 real-good and >=30
real-bad rows per feature kind).
"""

import argparse
import hashlib
import json
import os
import numpy as np

FEATURES = [
    "npf_read_faults",
    "npf_write_faults",
    "lstar_msr_writes",
    "dma_faults",
    "device_class_mismatch",
    "burst_rate_us",
]


def _burst(rng, n, mean, sigma, lo, hi):
    """Integer microsecond burst rate: lognormal, clipped, rounded."""
    v = rng.lognormal(mean=mean, sigma=sigma, size=n)
    return np.round(np.clip(v, lo, hi)).astype(np.float32)


def generate(n_rows: int, seed: int = 2026):
    rng = np.random.default_rng(seed)
    n_half = n_rows // 2
    n_other = n_rows - n_half

    # Benign telemetry: occasional single spurious fault or normal idle rates,
    # rare device probe mismatch, slow inter-trap intervals.
    b_npf_r = rng.poisson(0.05, n_half).astype(np.float32)
    b_npf_w = rng.poisson(0.03, n_half).astype(np.float32)
    b_lstar = rng.poisson(0.01, n_half).astype(np.float32)
    b_dma = rng.poisson(0.02, n_half).astype(np.float32)
    b_dev_mm = rng.binomial(1, 0.02, n_half).astype(np.float32)
    b_burst = _burst(rng, n_half, mean=7.2, sigma=0.8, lo=200.0, hi=100000.0)

    # Add a small slice of borderline benign bursts (e.g. heavy legitimate I/O)
    border_b = rng.random(n_half) < 0.08
    b_burst[border_b] = np.round(rng.uniform(80.0, 400.0, border_b.sum())).astype(np.float32)
    b_npf_r[border_b] += rng.binomial(1, 0.25, border_b.sum()).astype(np.float32)

    X_benign = np.stack([b_npf_r, b_npf_w, b_lstar, b_dma, b_dev_mm, b_burst], axis=1)
    y_benign = np.zeros(n_half, dtype=np.float32)

    # Malicious telemetry: mixtures of attack families:
    #   0: HV-RAM probing (high npf_read_faults, fast burst)
    #   1: R+X kernel patch attempt (high npf_write_faults)
    #   2: LSTAR syscall hook attempt (lstar_msr_writes >= 1)
    #   3: Rogue DMA / IOMMU sweep (dma_faults + device_class_mismatch)
    #   4: Combined fast burst attack
    fam = rng.integers(0, 5, size=n_other)
    m_npf_r = rng.poisson(0.15, n_other).astype(np.float32)
    m_npf_w = rng.poisson(0.10, n_other).astype(np.float32)
    m_lstar = rng.poisson(0.05, n_other).astype(np.float32)
    m_dma = rng.poisson(0.10, n_other).astype(np.float32)
    m_dev_mm = rng.binomial(1, 0.10, n_other).astype(np.float32)
    m_burst = _burst(rng, n_other, mean=4.2, sigma=0.9, lo=5.0, hi=5000.0)

    f0 = fam == 0
    m_npf_r[f0] += rng.integers(1, 12, f0.sum()).astype(np.float32)
    m_burst[f0] = np.round(rng.uniform(5.0, 250.0, f0.sum())).astype(np.float32)

    f1 = fam == 1
    m_npf_w[f1] += rng.integers(1, 10, f1.sum()).astype(np.float32)
    m_burst[f1] = np.round(rng.uniform(10.0, 350.0, f1.sum())).astype(np.float32)

    f2 = fam == 2
    m_lstar[f2] += rng.integers(1, 5, f2.sum()).astype(np.float32)

    f3 = fam == 3
    m_dma[f3] += rng.integers(1, 8, f3.sum()).astype(np.float32)
    m_dev_mm[f3] = rng.binomial(1, 0.85, f3.sum()).astype(np.float32)

    f4 = fam == 4
    m_npf_r[f4] += rng.integers(1, 6, f4.sum()).astype(np.float32)
    m_npf_w[f4] += rng.integers(1, 6, f4.sum()).astype(np.float32)
    m_lstar[f4] += rng.integers(0, 3, f4.sum()).astype(np.float32)
    m_dma[f4] += rng.integers(1, 5, f4.sum()).astype(np.float32)
    m_burst[f4] = np.round(rng.uniform(5.0, 120.0, f4.sum())).astype(np.float32)

    # Add a small slice of subtle/stealthy malicious rows so the model generalizes
    stealth = rng.random(n_other) < 0.05
    m_burst[stealth] = np.round(rng.uniform(150.0, 900.0, stealth.sum())).astype(np.float32)

    X_mal = np.stack([m_npf_r, m_npf_w, m_lstar, m_dma, m_dev_mm, m_burst], axis=1)
    y_mal = np.ones(n_other, dtype=np.float32)

    X = np.concatenate([X_benign, X_mal], axis=0)
    y = np.concatenate([y_benign, y_mal], axis=0)

    perm = rng.permutation(n_rows)
    return X[perm], y[perm]


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def write_meta(path: str, npz_path: str, rows: int, seed: int, X, y):
    benign = X[y == 0]
    mal = X[y == 1]
    meta = {
        "file": os.path.basename(npz_path),
        "sha256": _sha256(npz_path),
        "rows": int(rows),
        "features": FEATURES,
        "benign": int((y == 0).sum()),
        "anomalous": int((y == 1).sum()),
        "seed": int(seed),
        "seed_hex": hex(int(seed)),
        "generator": "gen_telemetry.py (synthetic, deterministic, integer-valued features)",
        "promoted": False,
        "benign_mean": {n: round(float(benign[:, i].mean()), 6) for i, n in enumerate(FEATURES)},
        "anomalous_mean": {n: round(float(mal[:, i].mean()), 6) for i, n in enumerate(FEATURES)},
    }
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        json.dump(meta, f, indent=2)
        f.write("\n")
    return meta


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=200000)
    ap.add_argument("--seed", type=int, default=2026)
    ap.add_argument("--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "telemetry.npz"))
    ap.add_argument("--meta", default="")
    args = ap.parse_args()

    X, y = generate(args.rows, args.seed)
    assert np.all(X == np.floor(X)), "features must be integer-valued"
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    np.savez_compressed(args.out, X=X, y=y, features=np.array(FEATURES))
    pos = int(y.sum())
    neg = len(y) - pos
    print(f"wrote {args.out}: rows={len(y)} benign={neg} malicious={pos} features={X.shape[1]}")
    print("feature means (benign):", np.round(X[y == 0].mean(axis=0), 3))
    print("feature means (malicious):", np.round(X[y == 1].mean(axis=0), 3))

    meta_path = args.meta or os.path.join(os.path.dirname(os.path.abspath(args.out)), "dataset-meta.json")
    meta = write_meta(meta_path, args.out, len(y), args.seed, X, y)
    print(f"wrote {meta_path}: sha256={meta['sha256']} promoted={meta['promoted']}")


if __name__ == "__main__":
    main()
