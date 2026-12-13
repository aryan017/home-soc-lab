#!/usr/bin/env python3
"""
Turn raw Wazuh alerts into the numbers that go on your resume.

Get the alerts from the manager:
    sudo cp /var/ossec/logs/alerts/alerts.json ~/alerts.json   # JSON lines, one alert per line

Sub-commands
  ttd    Time-to-detect for every simulated attack in testing/attack-log.csv
             python3 scripts/analyze_alerts.py ttd --alerts alerts.json
         -> prints a table, writes testing/ttd-results.csv

  noise  Lab alerts that fired OUTSIDE any attack window = false-positive candidates
             python3 scripts/analyze_alerts.py noise --alerts alerts.json
         -> grouped by rule with the field values that drive the noise, so you
            know what to put in local_rules_tuning.xml

  fp     Before/after tuning summary from testing/tuning-log.csv
             python3 scripts/analyze_alerts.py fp

Standard library only. Timestamps are compared in UTC.
"""
import argparse
import csv
import json
import pathlib
import sys
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

ROOT = pathlib.Path(__file__).resolve().parent.parent
ATTACK_LOG = ROOT / "testing" / "attack-log.csv"
TUNING_LOG = ROOT / "testing" / "tuning-log.csv"
TTD_OUT = ROOT / "testing" / "ttd-results.csv"

# Fields worth showing when a rule is noisy (first one present wins per alert)
NOISE_FIELDS = [
    "data.win.eventdata.sourceImage", "data.win.eventdata.parentImage",
    "data.win.eventdata.image", "data.win.eventdata.taskName",
    "data.win.eventdata.subjectUserName", "data.win.eventdata.ipAddress",
    "data.srcip", "data.src_ip", "data.alert.signature",
]


def parse_ts(s):
    """Accept Wazuh '2026-11-29T10:15:02.123+0000' and ISO '2026-11-29T10:15:02Z'."""
    s = s.strip().replace("Z", "+00:00")
    for fmt in ("%Y-%m-%dT%H:%M:%S.%f%z", "%Y-%m-%dT%H:%M:%S%z"):
        try:
            return datetime.strptime(s, fmt).astimezone(timezone.utc)
        except ValueError:
            pass
    return datetime.fromisoformat(s).astimezone(timezone.utc)


def get(d, dotted):
    for part in dotted.split("."):
        if not isinstance(d, dict) or part not in d:
            return None
        d = d[part]
    return d


def load_alerts(path, lab_only=True):
    alerts = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            try:
                a = json.loads(line)
            except json.JSONDecodeError:
                print(f"skip line {n}: not JSON", file=sys.stderr)
                continue
            if lab_only and "lab_detection" not in (get(a, "rule.groups") or []):
                continue
            try:
                a["_ts"] = parse_ts(a["timestamp"])
            except (KeyError, ValueError):
                continue
            alerts.append(a)
    alerts.sort(key=lambda a: a["_ts"])
    return alerts


def load_attacks(path):
    with open(path, newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r.get("test_id") and not r["test_id"].startswith("#")]
    for r in rows:
        r["_start"] = parse_ts(r["start_utc"])
        r["_rules"] = {x.strip() for x in r["expected_rules"].replace(";", " ").split() if x.strip()}
    return rows


def cmd_ttd(args):
    alerts = load_alerts(args.alerts)
    attacks = load_attacks(args.attacks)
    window = timedelta(minutes=args.window)
    results = []
    for atk in attacks:
        for rule_id in sorted(atk["_rules"]):
            hit = next((a for a in alerts
                        if str(get(a, "rule.id")) == rule_id
                        and atk["_start"] <= a["_ts"] <= atk["_start"] + window
                        and (not atk.get("agent") or get(a, "agent.name") == atk["agent"])), None)
            ttd = (hit["_ts"] - atk["_start"]).total_seconds() if hit else None
            results.append({
                "test_id": atk["test_id"], "attack": atk["attack"], "rule_id": rule_id,
                "detected": "Y" if hit else "N",
                "ttd_seconds": f"{ttd:.1f}" if ttd is not None else "",
                "first_alert_utc": hit["_ts"].isoformat() if hit else "",
                "description": get(hit, "rule.description") if hit else "",
            })
    with open(args.out, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=list(results[0].keys()) if results else ["test_id"])
        w.writeheader()
        w.writerows(results)

    print(f"{'test':<10} {'attack':<28} {'rule':<7} {'det':<4} {'TTD (s)':>8}")
    print("-" * 62)
    for r in results:
        print(f"{r['test_id']:<10} {r['attack'][:28]:<28} {r['rule_id']:<7} {r['detected']:<4} {r['ttd_seconds']:>8}")
    by_rule = defaultdict(list)
    for r in results:
        by_rule[r["rule_id"]].append(r)
    print("\nPer rule:")
    for rid, rs in sorted(by_rule.items()):
        det = [float(r["ttd_seconds"]) for r in rs if r["detected"] == "Y"]
        med = sorted(det)[len(det) // 2] if det else None
        flag = "" if len(rs) >= 3 else "   <- needs 3+ test runs"
        print(f"  {rid}: detected {len(det)}/{len(rs)} runs"
              + (f", median TTD {med:.1f}s, worst {max(det):.1f}s" if det else "") + flag)
    total = len(results)
    hits = sum(r["detected"] == "Y" for r in results)
    print(f"\nOverall: {hits}/{total} expected detections fired. Results -> {pathlib.Path(args.out).resolve()}")


def cmd_noise(args):
    alerts = load_alerts(args.alerts)
    attacks = load_attacks(args.attacks) if pathlib.Path(args.attacks).exists() else []
    window = timedelta(minutes=args.window)

    def in_attack(a):
        return any(atk["_start"] - timedelta(minutes=1) <= a["_ts"] <= atk["_start"] + window for atk in attacks)

    noise = [a for a in alerts if not in_attack(a)]
    if not noise:
        print("No lab alerts outside attack windows - nothing to tune.")
        return
    by_rule = defaultdict(list)
    for a in noise:
        by_rule[(get(a, "rule.id"), get(a, "rule.description"))].append(a)
    print(f"{len(noise)} lab alert(s) outside attack windows (false-positive candidates)\n")
    for (rid, desc), items in sorted(by_rule.items(), key=lambda kv: -len(kv[1])):
        print(f"[{rid}] x{len(items)}  {desc}")
        vals = Counter()
        for a in items:
            for f in NOISE_FIELDS:
                v = get(a, f)
                if v:
                    vals[f"{f.split('.')[-1]}={v}"] += 1
                    break
        for v, c in vals.most_common(args.top):
            print(f"      {c:>4}  {v}")
        print()
    print("Next: confirm each is benign, add a level-0 child rule to rules/wazuh/local_rules_tuning.xml,"
          " and record before/after counts in testing/tuning-log.csv")


def cmd_fp(args):
    with open(args.tuning, newline="", encoding="utf-8") as fh:
        rows = [r for r in csv.DictReader(fh) if r.get("rule_id") and not r["rule_id"].startswith("#")]
    if not rows:
        print("testing/tuning-log.csv has no data rows yet.")
        return
    agg = defaultdict(lambda: {"before_fp": 0, "after_fp": 0, "before_tp": 0, "after_tp": 0})
    for r in rows:
        ph = r["phase"].strip().lower()
        if ph not in ("before", "after"):
            continue
        agg[r["rule_id"]][f"{ph}_fp"] += int(r["false_positives"] or 0)
        agg[r["rule_id"]][f"{ph}_tp"] += int(r["true_positives"] or 0)
    print(f"{'rule':<8} {'FP before':>9} {'FP after':>9} {'FP cut':>7} {'TP before':>9} {'TP after':>9}")
    print("-" * 58)
    tb = ta = pb = pa = 0
    for rid, d in sorted(agg.items()):
        cut = (1 - d["after_fp"] / d["before_fp"]) * 100 if d["before_fp"] else 0
        warn = "  <- lost a true positive!" if d["after_tp"] < d["before_tp"] else ""
        print(f"{rid:<8} {d['before_fp']:>9} {d['after_fp']:>9} {cut:>6.0f}% {d['before_tp']:>9} {d['after_tp']:>9}{warn}")
        tb += d["before_fp"]; ta += d["after_fp"]; pb += d["before_tp"]; pa += d["after_tp"]
    overall = (1 - ta / tb) * 100 if tb else 0
    print("-" * 58)
    print(f"{'TOTAL':<8} {tb:>9} {ta:>9} {overall:>6.0f}% {pb:>9} {pa:>9}")
    if pa >= pb:
        print(f"\nResume line: tuned noisy rules to cut false positives by {overall:.0f}% while keeping all {pa} true detections.")
    else:
        print("\nTuning dropped true positives - loosen the exclusions before claiming this result.")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("ttd", "noise"):
        s = sub.add_parser(name)
        s.add_argument("--alerts", required=True, help="Wazuh alerts.json (JSON lines)")
        s.add_argument("--attacks", default=str(ATTACK_LOG), help="attack log CSV")
        s.add_argument("--window", type=int, default=15, help="minutes after attack start to search (default 15)")
        if name == "ttd":
            s.add_argument("--out", default=str(TTD_OUT))
        else:
            s.add_argument("--top", type=int, default=5)
    s = sub.add_parser("fp")
    s.add_argument("--tuning", default=str(TUNING_LOG))
    args = p.parse_args()
    {"ttd": cmd_ttd, "noise": cmd_noise, "fp": cmd_fp}[args.cmd](args)


if __name__ == "__main__":
    main()
