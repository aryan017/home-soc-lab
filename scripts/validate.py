#!/usr/bin/env python3
"""
Static checks for the detection content - run before every commit (and in CI).

    python3 scripts/validate.py

Checks
  * Wazuh rule files parse, rule IDs are unique and inside the lab range
  * every if_sid / if_matched_sid that points at a custom rule exists and is defined earlier
  * every detection rule has at least one MITRE ID and is in the lab_detection group
  * rules/catalog.json matches the XML (IDs, levels, MITRE IDs)
  * Sigma files parse (PyYAML) and carry the right ATT&CK tags
  * Navigator layer is up to date with the catalogue
  * Sysmon config is well-formed, Suricata SIDs are unique
Exit code 1 if anything fails.
"""
import json
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_coverage  # noqa: E402

errors, warnings = [], []


def err(msg):
    errors.append(msg)


def parse_wazuh(path):
    """Wazuh rule files have several top-level <group> elements - wrap them."""
    text = path.read_text(encoding="utf-8")
    try:
        root = ET.fromstring(f"<root>{text}</root>")
    except ET.ParseError as e:
        err(f"{path.name}: XML parse error: {e}")
        return []
    rules = []
    for group in root.iter("group"):
        gname = group.get("name", "")
        for rule in group.findall("rule"):
            rules.append((gname, rule))
    return rules


def check_wazuh():
    files = [ROOT / "rules/wazuh/local_rules.xml", ROOT / "rules/wazuh/local_rules_tuning.xml"]
    seen, order, details = {}, [], {}
    for f in files:
        for gname, rule in parse_wazuh(f):
            rid = int(rule.get("id"))
            if rid in seen:
                err(f"duplicate rule id {rid} ({f.name} and {seen[rid]})")
            seen[rid] = f.name
            order.append(rid)
            if not 100000 <= rid <= 120000:
                err(f"rule {rid}: outside custom range 100000-120000")
            refs = []
            for tag in ("if_sid", "if_matched_sid"):
                for el in rule.findall(tag):
                    refs += [int(x) for x in re.split(r"[,\s]+", el.text.strip()) if x]
            for ref in refs:
                if ref >= 100000 and ref not in order[:-1]:
                    err(f"rule {rid}: references {ref} which is not defined before it")
            mitre = [m.text.strip() for m in rule.findall("mitre/id")]
            lvl = int(rule.get("level"))
            if f.name == "local_rules.xml":
                if not mitre:
                    err(f"rule {rid}: no <mitre> id")
                if "lab_detection" not in gname:
                    err(f"rule {rid}: parent group is missing 'lab_detection'")
                if not rule.findtext("description", "").startswith("LAB R"):
                    err(f"rule {rid}: description should start with 'LAB Rxx:'")
            elif lvl != 0:
                err(f"tuning rule {rid}: should be level 0")
            for fld in rule.findall("field"):
                if fld.get("type") == "pcre2":
                    try:
                        re.compile(fld.text)
                    except re.error as e:
                        warnings.append(f"rule {rid}: field {fld.get('name')} regex not Python-compatible ({e}) - verify with wazuh-logtest")
            details[rid] = {"level": lvl, "mitre": set(mitre)}
    return details


def check_catalog(details):
    cat = json.loads((ROOT / "rules/catalog.json").read_text(encoding="utf-8"))
    cat_ids = set()
    for r in cat["rules"]:
        wid = r["wazuh_id"]
        cat_ids.add(wid)
        d = details.get(wid)
        if not d:
            err(f"catalog {r['id']}: wazuh rule {wid} not found in XML")
            continue
        if d["level"] != r["level"]:
            err(f"catalog {r['id']}: level {r['level']} != XML level {d['level']}")
        if d["mitre"] != set(r["techniques"]):
            err(f"catalog {r['id']}: techniques {sorted(r['techniques'])} != XML {sorted(d['mitre'])}")
        for key in ("sigma", "simulation", "report"):
            if not (ROOT / r[key]).exists():
                err(f"catalog {r['id']}: {key} file missing: {r[key]}")
        for t in r["techniques"]:
            if t not in cat["technique_names"]:
                err(f"catalog {r['id']}: technique {t} has no entry in technique_names")
    detections = {rid for rid, d in details.items() if d["level"] > 0}
    for rid in sorted(detections - cat_ids):
        err(f"XML rule {rid} is not in rules/catalog.json")
    return cat


def check_sigma(cat):
    try:
        import yaml
    except ImportError:
        warnings.append("PyYAML not installed - Sigma checks skipped (pip install pyyaml)")
        return
    for r in cat["rules"]:
        path = ROOT / r["sigma"]
        if not path.exists():
            continue
        try:
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        except yaml.YAMLError as e:
            err(f"{path.name}: YAML error {e}")
            continue
        tags = set()
        for d in docs:
            for k in ("title", "id"):
                if k not in d:
                    err(f"{path.name}: document missing '{k}'")
            if "correlation" not in d and "detection" not in d:
                err(f"{path.name}: document has neither detection nor correlation")
            tags |= set(d.get("tags", []))
        for t in r["techniques"]:
            if f"attack.{t.lower()}" not in tags:
                err(f"{path.name}: missing tag attack.{t.lower()}")


def check_navigator(cat):
    path = ROOT / "attack-navigator/soc-lab-coverage.json"
    if not path.exists():
        err("Navigator layer missing - run scripts/build_coverage.py")
        return
    current = json.loads(path.read_text(encoding="utf-8"))
    expected = build_coverage.build_layer(cat)
    if current != expected:
        err("Navigator layer is stale - run scripts/build_coverage.py")


def check_misc():
    try:
        ET.parse(ROOT / "config/sysmon/sysmon-lab.xml")
    except ET.ParseError as e:
        err(f"sysmon-lab.xml: {e}")
    for f in ("config/wazuh/windows-agent.conf", "config/wazuh/linux-agent.conf"):
        try:
            ET.parse(ROOT / f)
        except ET.ParseError as e:
            err(f"{f}: {e}")
    sids = re.findall(r"sid:(\d+);", (ROOT / "config/suricata/local.rules").read_text())
    if len(sids) != len(set(sids)):
        err("config/suricata/local.rules: duplicate sid")


def main():
    details = check_wazuh()
    cat = check_catalog(details)
    check_sigma(cat)
    check_navigator(cat)
    check_misc()
    for w in warnings:
        print(f"WARN  {w}")
    for e in errors:
        print(f"FAIL  {e}")
    n_det = sum(1 for d in details.values() if d["level"] > 0)
    n_tech = len({t for d in details.values() for t in d["mitre"]})
    if errors:
        print(f"\n{len(errors)} problem(s) found.")
        sys.exit(1)
    print(f"OK  {n_det} detection rules, {len(details) - n_det} tuning rules, {n_tech} ATT&CK techniques - all checks passed.")


if __name__ == "__main__":
    main()
