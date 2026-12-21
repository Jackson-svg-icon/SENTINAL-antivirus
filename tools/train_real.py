#!/usr/bin/env python3
"""Train on REAL labeled telemetry (dataset/*.jsonl) with strict promotion guardrails.

- Real rows = label in {good,bad} AND provenance in {real-*, human-labelled}.
  simulated-* rows are counted/reported separately and never promote a model.
- A kind is trained only with >=30 good AND >=30 bad real rows; stratified holdout.
- Holdout metrics here are REAL-data numbers, reported separately from synthetic
  (tools/training-report.json) and never averaged together.
- --promote additionally requires real holdout accuracy >= 0.80 per trained kind;
  it installs ONLY the driver submodel into src/Sentinel.Core/Ai/model.json
  (other submodels keep their synthetic weights until their own data suffices).
Exit: 0 trained(+maybe promoted) · 3 insufficient real data · 1 error.
"""
import argparse, json, math, pathlib, random, sys
from collections import Counter, defaultdict

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
from train_model import DRIVER_FEATURES, SURFACE_FEATURES, DEVICE_FEATURES, sigmoid  # shared feature lists + math

FEATURES = {"driver": DRIVER_FEATURES, "surface": SURFACE_FEATURES, "device": DEVICE_FEATURES}
SEED = 20261221
MIN_PER_CLASS = 30
MIN_ACCURACY = 0.80


def load_rows(dataset_dir):
    rows = []
    for p in sorted(pathlib.Path(dataset_dir).glob("*.jsonl")):
        for line in open(p, encoding="utf-8-sig"):
            line = line.strip()
            if not line: continue
            try: rows.append(json.loads(line))
            except Exception as e: print(f"warn: bad json line in {p}: {e}")
    return rows


def is_real(r):
    return r.get("label") in ("good", "bad") and (
        str(r.get("provenance", "")).startswith("real-") or r.get("provenance") == "human-labelled")


def to_xy(rows, kind):
    feats = FEATURES[kind]
    xy = []
    for r in rows:
        if r.get("kind") != kind or not is_real(r): continue
        f = r.get("features") or {}
        if any(k not in f for k in feats): continue
        xy.append(([float(f[k]) for k in feats], 1 if r["label"] == "bad" else 0))
    return xy


def train(samples, nfeat, epochs=900, lr=0.6, l2=0.001):
    w = [0.0]*nfeat; b = 0.0
    for _ in range(epochs):
        gw = [0.0]*nfeat; gb = 0.0
        for x, y in samples:
            err = sigmoid(sum(wi*xi for wi, xi in zip(w, x)) + b) - y
            for i in range(nfeat): gw[i] += err*x[i]
            gb += err
        n = len(samples)
        for i in range(nfeat): w[i] -= lr*(gw[i]/n + l2*w[i])
        b -= lr*gb/n
    return w, b


def evaluate(samples, w, b):
    tp = fp = tn = fn = 0
    for x, y in samples:
        pred = 1 if sigmoid(sum(wi*xi for wi, xi in zip(w, x)) + b) >= 0.5 else 0
        if pred == 1 and y == 1: tp += 1
        elif pred == 1: fp += 1
        elif y == 1: fn += 1
        else: tn += 1
    n = max(1, tp+fp+tn+fn)
    return {"n": tp+fp+tn+fn, "accuracy": round((tp+tn)/n, 4),
            "precision": round(tp/(tp+fp), 4) if tp+fp else 0.0,
            "recall": round(tp/(tp+fn), 4) if tp+fn else 0.0,
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", default=str(ROOT / "dataset"))
    ap.add_argument("--promote", action="store_true")
    a = ap.parse_args()
    rng = random.Random(SEED)
    rows = load_rows(a.dataset)
    counts = Counter((r.get("kind"), r.get("label"), r.get("provenance")) for r in rows)
    report = {
        "generatedFrom": "tools/train_real.py (real telemetry; NOT synthetic)",
        "totalRows": len(rows),
        "counts": {f"{k[0]}|{k[1]}|{k[2]}": v for k, v in sorted(counts.items(), key=lambda kv: str(kv[0]))},
        "kinds": {},
        "promoted": False,
        "note": "Real-data holdout metrics only. Synthetic metrics live in tools/training-report.json and are never mixed into these numbers.",
    }
    trained_any = False
    candidate = {}
    for kind in FEATURES:
        xy = to_xy(rows, kind)
        good = sum(1 for _, y in xy if y == 0); bad = sum(1 for _, y in xy if y == 1)
        entry = {"realGood": good, "realBad": bad}
        if good < MIN_PER_CLASS or bad < MIN_PER_CLASS:
            entry["status"] = "INSUFFICIENT_DATA"
            entry["needs"] = f">={MIN_PER_CLASS} good and >={MIN_PER_CLASS} bad real rows (have {good}/{bad})"
            report["kinds"][kind] = entry
            continue
        rng.shuffle(xy)
        # stratified-ish split: shuffle within class then take 80/20 each
        pos = [s for s in xy if s[1] == 1]; neg = [s for s in xy if s[1] == 0]
        rng.shuffle(pos); rng.shuffle(neg)
        def split(v):
            c = int(len(v)*0.8); return v[:c], v[c:]
        trp, tep = split(pos); trn, ten = split(neg)
        trainset = trp + trn; testset = tep + ten
        w, b = train(trainset, len(FEATURES[kind]))
        metrics = evaluate(testset, w, b)
        entry.update({"status": "TRAINED", "holdoutReal": metrics, "trainSize": len(trainset)})
        report["kinds"][kind] = entry
        candidate[kind] = {"features": FEATURES[kind], "weights": [round(x, 6) for x in w],
                           "bias": round(b, 6), "threshold": 0.5, "holdoutReal": metrics}
        trained_any = True

    out_report = ROOT / "tools" / "training-report-real.json"
    out_report.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report, indent=2))
    if not trained_any:
        print("INSUFFICIENT real labeled data — no model trained, production synthetic model unchanged.")
        print("Collect more real telemetry (tools/collect_real.py) and human-label null rows.")
        return 3

    cand_path = ROOT / "tools" / "model.real.candidate.json"
    cand_path.write_text(json.dumps({"trainedOn": "real telemetry via tools/train_real.py", "models": candidate}, indent=2) + "\n")
    print("candidate written:", cand_path)

    if a.promote:
        if "driver" not in candidate:
            print("promotion refused: no trained driver model")
            return 3
        if candidate["driver"]["holdoutReal"]["accuracy"] < MIN_ACCURACY:
            print(f"promotion refused: driver real holdout accuracy {candidate['driver']['holdoutReal']['accuracy']} < {MIN_ACCURACY}")
            return 3
        model_path = ROOT / "src" / "Sentinel.Core" / "Ai" / "model.json"
        model = json.loads(model_path.read_text())
        model["models"]["driver"] = {k: candidate["driver"][k] for k in ("features", "weights", "bias", "threshold")}
        model["trainedOn"] = f"driver: REAL telemetry holdout acc={candidate['driver']['holdoutReal']['accuracy']}; surface/device: synthetic seed={SEED} (tools/train_model.py)"
        model_path.write_text(json.dumps(model, indent=2) + "\n")
        report["promoted"] = True
        out_report.write_text(json.dumps(report, indent=2) + "\n")
        print("PROMOTED driver model into Ai/model.json (rebuild required).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
