#!/usr/bin/env python3
"""Train Sentinel's tiny AI risk models (logistic regression = a soft perceptron).

Why synthetic data: there is no labelled corpus of "malicious EL2/guest events" we can
legally or practicallyship, and inventing accuracy claims against real malware would be
dishonest. Instead we generate labelled *feature templates* for the exact events
Sentinel can observe (driver signature states, ACPI drift, USB/HID behaviour), add
noise, train small logistic models with plain gradient descent (stdlib only), and
export weights as JSON that the C# scorer embeds. Report metrics are on held-out
*synthetic* data only -- see README "AI honesty" section. Re-run after any feature change.
"""
import json, math, random, pathlib, datetime

SEED = 20261221
rng = random.Random(SEED)
ROOT = pathlib.Path(__file__).resolve().parent.parent

DRIVER_FEATURES = ["unsigned", "test_signed_suspected", "invalid_signature", "unknown_signature",
                   "self_signed_signer", "chain_untrusted", "path_outside_standard", "no_service_entry",
                   "boot_start_service", "hash_changed_vs_baseline", "signature_changed_vs_baseline",
                   "signer_changed_vs_baseline"]
SURFACE_FEATURES = ["acpi_checksum_invalid_ratio", "acpi_changed_ratio", "acpi_added_ratio",
                    "acpi_removed_ratio", "xsdt_mismatch_ratio", "cpu_identity_changed",
                    "hypervisor_bit_changed", "hvci_disabled", "secureboot_disabled", "testsigning_on"]
DEVICE_FEATURES = ["is_keyboard_hid", "report_rate_norm", "unknown_vendor", "new_device",
                   "regular_burst", "sustained_high_rate", "hid_over_usb", "spoofed_class"]


def vec(features, **kw):
    v = {f: 0.0 for f in features}
    v.update(kw)
    return [min(1.0, max(0.0, v[f] + rng.uniform(-0.04, 0.04))) for f in features]


def gen_driver():
    benign = [
        {},                                                   # signed, standard path, has service
        {"unknown_signature": 1.0},                           # catalog-signed, check unavailable (non-elevated)
        {"boot_start_service": 1.0},                          # legitimate boot driver
        {"hash_changed_vs_baseline": 1.0},                    # plausible legitimate driver update
        {"chain_untrusted": 0.3},                             # vendor chain quirk, digest valid
        {"no_service_entry": 1.0},                            # signed inbox boot module (hal.dll, kd.dll, BOOTVID...) has no service key
        {"path_outside_standard": 1.0, "no_service_entry": 0.5},  # signed vendor driver installed outside DriverStore (e.g. VirtualBox)
        {"unknown_signature": 1.0, "no_service_entry": 1.0},  # catalog-signed inbox module, catalog check unavailable non-elevated
    ]
    malicious = [
        {"unsigned": 1, "path_outside_standard": 1, "no_service_entry": 1},
        {"test_signed_suspected": 1, "self_signed_signer": 1, "chain_untrusted": 1, "boot_start_service": 0.5},
        {"invalid_signature": 1, "hash_changed_vs_baseline": 1},
        {"unknown_signature": 1, "path_outside_standard": 1, "no_service_entry": 1},
        {"hash_changed_vs_baseline": 1, "signature_changed_vs_baseline": 1, "signer_changed_vs_baseline": 1, "invalid_signature": 0.5},
        {"unsigned": 1, "boot_start_service": 1},
    ]
    out = []
    for _ in range(4000):
        label = rng.randint(0, 1)
        tpl = rng.choice(malicious if label else benign)
        if rng.random() < 0.015: label ^= 1
        out.append((vec(DRIVER_FEATURES, **tpl), label))
    return out


def gen_surface():
    benign = [
        {"xsdt_mismatch_ratio": rng.uniform(0.3, 0.8)},       # probed signatures < XSDT entries (duplicate SSDTs)
        {"xsdt_mismatch_ratio": 0.7, "testsigning_on": 0.5},
        {"acpi_changed_ratio": 0.05, "xsdt_mismatch_ratio": 0.7},  # one table legitimately revised
        {"hvci_disabled": 0.0, "secureboot_disabled": 0.0, "xsdt_mismatch_ratio": 0.5},
    ]
    malicious = [
        {"acpi_changed_ratio": rng.uniform(0.5, 1.0), "acpi_added_ratio": 0.3, "xsdt_mismatch_ratio": 0.9},
        {"acpi_checksum_invalid_ratio": rng.uniform(0.3, 1.0)},
        {"cpu_identity_changed": 1, "hypervisor_bit_changed": 1, "acpi_changed_ratio": 0.4},
        {"hvci_disabled": 1, "testsigning_on": 1, "acpi_removed_ratio": 0.5},
        {"secureboot_disabled": 1, "acpi_changed_ratio": 0.6},
    ]
    out = []
    for _ in range(4000):
        label = rng.randint(0, 1)
        tpl = rng.choice(malicious if label else benign)
        if rng.random() < 0.015: label ^= 1
        out.append((vec(SURFACE_FEATURES, **tpl), label))
    return out


def gen_device():
    benign = [
        {"is_keyboard_hid": 1, "hid_over_usb": 1, "report_rate_norm": 0.05},
        {"new_device": 1},                                    # new mouse/storage, known vendor
        {"unknown_vendor": 1, "new_device": 1, "report_rate_norm": 0.02},
        {"is_keyboard_hid": 1, "hid_over_usb": 1, "report_rate_norm": 0.25},  # fast typist
    ]
    malicious = [
        {"is_keyboard_hid": 1, "unknown_vendor": 1, "report_rate_norm": rng.uniform(0.8, 1.0),
         "regular_burst": 1, "sustained_high_rate": 1, "new_device": 1, "hid_over_usb": 1, "spoofed_class": 1},
        {"is_keyboard_hid": 1, "report_rate_norm": 1.0, "regular_burst": 1, "sustained_high_rate": 1, "hid_over_usb": 1},
        {"is_keyboard_hid": 1, "unknown_vendor": 1, "report_rate_norm": 0.5, "regular_burst": 0.8, "hid_over_usb": 1, "spoofed_class": 1},
    ]
    out = []
    for _ in range(4000):
        label = rng.randint(0, 1)
        tpl = rng.choice(malicious if label else benign)
        if rng.random() < 0.015: label ^= 1
        out.append((vec(DEVICE_FEATURES, **tpl), label))
    return out


def sigmoid(z):
    return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z))))


def train(samples, nfeat, epochs=900, lr=0.6, l2=0.001):
    w = [0.0] * nfeat; b = 0.0
    for _ in range(epochs):
        gw = [0.0] * nfeat; gb = 0.0
        for x, y in samples:
            p = sigmoid(sum(wi * xi for wi, xi in zip(w, x)) + b)
            err = p - y
            for i in range(nfeat): gw[i] += err * x[i]
            gb += err
        n = len(samples)
        for i in range(nfeat):
            w[i] -= lr * (gw[i] / n + l2 * w[i])
        b -= lr * gb / n
    return w, b


def evaluate(samples, w, b):
    tp = fp = tn = fn = 0
    for x, y in samples:
        pred = 1 if sigmoid(sum(wi * xi for wi, xi in zip(w, x)) + b) >= 0.5 else 0
        if pred == 1 and y == 1: tp += 1
        elif pred == 1: fp += 1
        elif y == 1: fn += 1
        else: tn += 1
    acc = (tp + tn) / max(1, tp + fp + tn + fn)
    prec = tp / (tp + fp) if tp + fp else 0.0
    rec = tp / (tp + fn) if tp + fn else 0.0
    return {"n": len(samples), "accuracy": round(acc, 4), "precision": round(prec, 4), "recall": round(rec, 4),
            "tp": tp, "fp": fp, "tn": tn, "fn": fn}


def fit(features, gen):
    samples = gen()
    rng.shuffle(samples)
    cut = int(len(samples) * 0.8)
    tr, te = samples[:cut], samples[cut:]
    w, b = train(tr, len(features))
    return {"features": features,
            "weights": [round(x, 6) for x in w],
            "bias": round(b, 6),
            "threshold": 0.5,
            "holdout": evaluate(te, w, b),
            "trainSize": len(tr)}


def main():
    model = {
        "format": "sentinel-ai/1",
        "trainedOn": f"synthetic templates seed={SEED} generated {datetime.datetime.now(datetime.timezone.utc).date().isoformat()}; stdlib logistic regression",
        "warning": "Trained on synthetic feature templates only. Holdout metrics describe the synthetic generator, NOT real-world malware detection accuracy.",
        "models": {
            "driver": fit(DRIVER_FEATURES, gen_driver),
            "surface": fit(SURFACE_FEATURES, gen_surface),
            "device": fit(DEVICE_FEATURES, gen_device),
        },
    }
    out = ROOT / "src" / "Sentinel.Core" / "Ai" / "model.json"
    out.write_text(json.dumps(model, indent=2) + "\n")
    report = ROOT / "tools" / "training-report.json"
    report.write_text(json.dumps(model, indent=2) + "\n")
    print("wrote", out)
    for name, m in model["models"].items():
        print(name, m["holdout"])


if __name__ == "__main__":
    main()
