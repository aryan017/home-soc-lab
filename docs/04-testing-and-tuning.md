# 04 - Testing, tuning & measuring

This is where the resume numbers come from. The goal: every rule tested 3+ times, time-to-detect measured, false positives recorded and tuned down **without losing a true positive**.

## The loop

```
baseline (no attacks, 1-7 days)  ->  run attack x3  ->  confirm alerts  ->  measure TTD
        │                                                     │
        └──────────── find noise ◄── analyze_alerts noise ◄───┘
                           │
                     add level-0 tuning rule  ->  re-baseline  ->  record before/after
```

## 1. Baseline (find the noise first)
Let the lab run with **no attacks** for a day or more so normal activity (updates, logons, scheduled tasks) accumulates. Then pull the alerts and see what your rules fire on by themselves:

```bash
sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts.json
python3 scripts/analyze_alerts.py noise --alerts ~/alerts.json
```

This groups lab alerts that fired **outside** any attack window and shows the field values driving them (e.g. `taskName=\Microsoft\Windows\...`, `sourceImage=...MsMpEng.exe`). Those are your false-positive candidates.

## 2. Run the attacks
Follow `simulations/ATTACK-PLAYBOOK.md`. Run **each attack at least 3 times**. The scripts record the start time in `attack-log-*.csv`; copy those rows into `testing/attack-log.csv` (one row per run, with the expected rule IDs). Example:

```
T01-run1,SSH brute force,T1110.001,100100;100101,2026-12-01T10:15:00Z,ubuntu-srv,hydra 24 guesses
T01-run2,SSH brute force,T1110.001,100100;100101,2026-12-01T10:40:00Z,ubuntu-srv,repeat
T01-run3,SSH brute force,T1110.001,100100;100101,2026-12-01T11:05:00Z,ubuntu-srv,repeat
```

## 3. Measure time-to-detect

```bash
python3 scripts/analyze_alerts.py ttd --alerts ~/alerts.json
```

For each test it finds the first matching alert inside the window and reports the delay. It also summarises per rule (detections out of runs, median and worst TTD) and flags any rule with fewer than 3 runs. Output is saved to `testing/ttd-results.csv`. Typical lab results: single-event rules (R06-R15) detect in **seconds**; threshold rules (R01, R03, R05) detect once the count is crossed, usually **under a minute**.

## 4. Tune the false positives
For each noise source from step 1 that you've confirmed is benign:

1. Add a **level-0 child rule** under the noisy rule in `rules/wazuh/local_rules_tuning.xml` that matches the benign pattern (there are 7 worked examples in that file).
2. Write down what and why in `testing/tuning-log.csv` with `phase=before` counts.
3. Redeploy rules, re-baseline, record `phase=after` counts.
4. **Re-run the attacks** to prove the true positives still fire.

```bash
python3 scripts/analyze_alerts.py fp      # before/after summary from tuning-log.csv
```

It prints the FP reduction per rule and overall, and warns if `after` true positives dropped below `before` - which would mean your exclusion is too broad.

### Golden rule of tuning
> Never suppress by raising a detection's severity to 0 or deleting it. Always add a **specific** level-0 child that matches only the benign case. If you can't describe the benign case precisely, you don't understand the false positive yet.

## 5. What "good" looks like (targets)
- **10+ rules** firing on real telemetry (you have 15).
- **8+ ATT&CK techniques** (you have 11).
- Every rule exercised **3+ times**; TTD recorded.
- False positives **down ~60%** from baseline after tuning, **true positives unchanged**.

The exact FP % depends on your baseline - the `fp` command computes it from your own numbers so the figure on your resume is real and defensible.

## 6. Keep the evidence
- `testing/ttd-results.csv` and the `fp` output -> screenshots / paste into the reports.
- `screenshots/` -> one per attack showing the alert, plus the ATT&CK Navigator layer.
- Commit `testing/attack-log.csv` and `testing/tuning-log.csv` so the whole measurement is reproducible.
