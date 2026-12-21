# Labeled dataset

`schema.json` defines the row format. `seed/` is not used — generated files land
next to this README:

- `real-collected.jsonl` — produced by `tools/collect_real.py` from real guest
  scans on the dev host (run it yourself to regenerate/extend):
  ```powershell
  py tools\collect_real.py --report <guest-report.json> [--baseline <baseline.json>] `
      [--bot-log <sentinel-bot-alerts.jsonl>] [--tamper-simulation] -o dataset\real-collected.jsonl
  ```
- Auto-labelling authority is deterministic: digest-verified `Signed` drivers are
  `good`; `Unsigned`/`TestSignedSuspected`/`InvalidSignature` are `bad`;
  `Unknown` (e.g. catalog check needs elevation) stays `null` for human review.
  Surface rows are labelled by baseline diff when a baseline is supplied.
  Bot `--simulate-badusb` events are `provenance=simulation` and never count as real.

Train + evaluate (real holdout reported separately from synthetic numbers):
```powershell
py tools\train_real.py            # writes tools\training-report-real.json; exit 3 = insufficient real data
py tools\train_real.py --promote  # only if thresholds pass: installs candidate into Ai/model.json (driver model only)
```

**Current honest status:** the dev host has real *good* examples (148 digest-verified
drivers from the last scan) but no organically occurring *bad* driver/device events —
so `train_real.py` correctly reports **INSUFFICIENT_DATA** and does not promote.
Collect scans wherever unsigned/test-signed drivers or BadUSB-shaped devices actually
appear (labelled by the deterministic checks), or human-label `null` rows, then retrain.
Synthetic-trained weights (`tools/train_model.py`) remain the shipped triage model
until real promotion passes the guardrails.
