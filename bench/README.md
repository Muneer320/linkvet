# Benchmark

Static checks only. The runner does not install, clone, or execute a target.

```bash
python3 bench/fetch_datasets.py   # rebuilds bench/datasets from the public sources
npx tsx bench/run.mjs --out bench/results/after.jsonl
```

`bench/datasets/items.jsonl` is the labeled set (1,039 rows, retrieved 2026-12-03). `manifest.json` records each source and date. `bench/cache/` and `bench/results/` are gitignored.

The split is `sha256(id)` first byte mod 10. Below 3 is test. Tune on train errors. The metrics are precision, recall, and false-positive rate for a flag (suspicious or BS), plus the BS-only cut and a substantive cut that ignores `package.not-found`. Skipped rows stay out of those rates.

The write-up of the v0.1 beta run is [docs/ACCURACY.md](../docs/ACCURACY.md).
