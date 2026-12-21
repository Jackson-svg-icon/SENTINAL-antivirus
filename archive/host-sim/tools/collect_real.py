#!/usr/bin/env python3
"""Collect REAL labeled rows from guest sensor outputs.

Inputs: Sentinel guest report JSON(s) (Antivirus scan --output), optional baseline
report for surface-diff labelling, optional Bot JSONL alerts.
Auto-label authority is deterministic (never the AI score):
  driver Signed (digest/catalog verified) -> good
  driver Unsigned/TestSignedSuspected/InvalidSignature -> bad
  driver Unknown -> null (human review)
  surface: baseline diff with integrity regression or >=50% ACPI change -> bad;
           no baseline -> unknown (checksum-invalid -> suspicious)
Bot simulation events -> provenance=simulation (excluded from real training).
"""
import argparse, hashlib, json, pathlib

def driver_features(d):
    sig = d.get("signature") or {}
    st = sig.get("status", "Unknown")
    flags = d.get("flags") or []
    return {
        "unsigned": 1 if st == "Unsigned" else 0,
        "test_signed_suspected": 1 if st == "TestSignedSuspected" else 0,
        "invalid_signature": 1 if st in ("InvalidSignature", "Expired") else 0,
        "unknown_signature": 1 if st == "Unknown" else 0,
        "self_signed_signer": 1 if sig.get("signerSelfSigned") else 0,
        "chain_untrusted": 1 if sig.get("chainBuildsToTrustedRoot") is False else 0,
        "path_outside_standard": 1 if "path-outside-system32-or-driverstore" in flags else 0,
        "no_service_entry": 1 if not d.get("serviceName") else 0,
        "boot_start_service": 1 if d.get("serviceStart") == 0 else 0,
        "hash_changed_vs_baseline": 0, "signature_changed_vs_baseline": 0, "signer_changed_vs_baseline": 0,
    }

def rid(prefix, key):
    return prefix + "-" + hashlib.sha256(key.encode()).hexdigest()[:12]

def surface_features(cur, base):
    tables = (cur.get("surface") or {}).get("acpi", {}).get("tables", []) if cur else []
    invalid = sum(1 for t in tables if not t.get("checksumValid", True))
    changed = added = removed = 0
    if base:
        bt = {t["signature"]: t.get("sha256","") for t in (base.get("surface") or {}).get("acpi", {}).get("tables", [])}
        ct = {t["signature"]: t.get("sha256","") for t in tables}
        changed = sum(1 for k in ct if k in bt and ct[k] != bt[k])
        added = sum(1 for k in ct if k not in bt)
        removed = sum(1 for k in bt if k not in ct)
        n = max(1, len(bt))
        changed, added, removed = changed/n, added/max(1,len(ct)), removed/n
    integ = cur.get("integrity") or {}
    xsdt = next((t for t in tables if t.get("signature") == "XSDT"), None)
    mismatch = 0.0
    if xsdt and xsdt.get("pointerEntryCount"):
        mismatch = max(0.0, min(1.0, (xsdt["pointerEntryCount"] - len(tables)) / xsdt["pointerEntryCount"]))
    return {
        "acpi_checksum_invalid_ratio": invalid / max(1, len(tables)),
        "acpi_changed_ratio": changed, "acpi_added_ratio": added, "acpi_removed_ratio": removed,
        "xsdt_mismatch_ratio": mismatch,
        "cpu_identity_changed": 0, "hypervisor_bit_changed": 0,
        "hvci_disabled": 1 if integ.get("hvci") == "Disabled" else 0.5 if integ.get("hvci") == "Unknown" else 0,
        "secureboot_disabled": 1 if integ.get("secureBoot") == "Disabled" else 0.5 if integ.get("secureBoot") == "Unknown" else 0,
        "testsigning_on": 1 if integ.get("testSigning") == "Yes" else 0.5 if integ.get("testSigning") == "Unknown" else 0,
    }

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--report", action="append", required=True)
    ap.add_argument("--baseline")
    ap.add_argument("--bot-log")
    ap.add_argument("--tamper-simulation", action="store_true", help="baseline was synthetically tampered (provenance marker)")
    ap.add_argument("-o", "--output", default="dataset/real-collected.jsonl")
    a = ap.parse_args()

    baseline = json.load(open(a.baseline, encoding="utf-8-sig")) if a.baseline else None
    base_by_key = {}
    if baseline:
        for d in baseline.get("drivers", []):
            k = d.get("serviceName") or d.get("imageName", "")
            base_by_key[k.lower()] = d

    rows = []
    for rp in a.report:
        rep = json.load(open(rp, encoding="utf-8-sig"))
        ts = rep.get("generatedUtc", "")
        for d in rep.get("drivers", []):
            st = (d.get("signature") or {}).get("status", "Unknown")
            feats = driver_features(d)
            if baseline:
                b = base_by_key.get((d.get("serviceName") or d.get("imageName","")).lower())
                if b:
                    if b.get("sha256") and d.get("sha256") and b["sha256"] != d["sha256"]:
                        feats["hash_changed_vs_baseline"] = 1
                    if (b.get("signature") or {}).get("status") != st:
                        feats["signature_changed_vs_baseline"] = 1
                    bt = (b.get("signature") or {}).get("signerThumbprint"); ct_ = (d.get("signature") or {}).get("signerThumbprint")
                    if bt and ct_ and bt != ct_:
                        feats["signer_changed_vs_baseline"] = 1
            if st == "Signed":
                label, prov = "good", "real-scan-auto-verified"
            elif st in ("Unsigned", "TestSignedSuspected", "InvalidSignature"):
                label, prov = "bad", "real-scan-auto-verified"
            elif st == "Expired":
                label, prov = "suspicious", "real-scan-auto-verified"
            else:
                label, prov = None, "real-scan"
            rows.append({
                "id": rid("drv", rp + d.get("imageName","")), "kind": "driver", "label": label,
                "provenance": prov, "timestampUtc": ts, "source": "guest-report",
                "features": feats,
                "context": {"imageName": d.get("imageName"), "imagePath": d.get("imagePath"),
                            "serviceName": d.get("serviceName"), "signatureStatus": st,
                            "signerSubject": (d.get("signature") or {}).get("signerSubject"),
                            "verificationDetail": (d.get("signature") or {}).get("verificationDetail"),
                            "aiRiskScoreHint": d.get("aiRiskScore")},
            })
        # surface row
        feats = surface_features(rep, baseline)
        if baseline:
            integ_bad = (rep.get("integrity") or {})
            base_integ = baseline.get("integrity") or {}
            regressed = (integ_bad.get("hvci") == "Disabled" and base_integ.get("hvci") != "Disabled") or \
                        (integ_bad.get("testSigning") == "Yes") or feats["acpi_changed_ratio"] >= 0.5
            label = "bad" if regressed else "good"
            prov = "simulated-tamper" if a.tamper_simulation else "real-scan-diff"
        else:
            label = "suspicious" if feats["acpi_checksum_invalid_ratio"] > 0 else None
            prov = "real-scan"
        rows.append({
            "id": rid("surf", rp), "kind": "surface", "label": label, "provenance": prov,
            "timestampUtc": ts, "source": "guest-report", "features": feats,
            "context": {"report": rp, "integrity": rep.get("integrity")},
        })

    if a.bot_log:
        for line in open(a.bot_log, encoding="utf-8-sig"):
            line = line.strip()
            if not line: continue
            try: ev = json.loads(line)
            except Exception: continue
            feats = ev.get("aiFeatures") or {}
            if not feats: continue
            sim = bool(ev.get("isSimulation")) or ev.get("kind") == "simulation"
            if sim:
                label, prov = "bad", "simulation"
            elif ev.get("kind") == "keyboard-burst":
                label, prov = "suspicious", "real-scan"
            elif ev.get("kind") == "new-device":
                label, prov = None, "real-scan"
            else:
                continue
            dev = ev.get("device") or {}
            rows.append({
                "id": rid("dev", a.bot_log + str(ev.get("timestampUtc")) + (dev.get("instanceId") or ev.get("kind",""))),
                "kind": "device", "label": label, "provenance": prov,
                "timestampUtc": ev.get("timestampUtc", ""), "source": "bot-jsonl",
                "features": feats,
                "context": {"kind": ev.get("kind"), "message": ev.get("message"), "device": dev,
                            "keysPerSecond": ev.get("keysPerSecond")},
            })

    out = pathlib.Path(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        for r in rows: f.write(json.dumps(r) + "\n")
    from collections import Counter
    print("wrote", out, len(rows), "rows")
    print("by label:", dict(Counter(str(r["label"]) for r in rows)))
    print("by provenance:", dict(Counter(r["provenance"] for r in rows)))

if __name__ == "__main__":
    main()
