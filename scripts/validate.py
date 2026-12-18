#!/usr/bin/env python3
"""Offline checks for catalog.yaml and rulesets/*.json (run in CI on every PR)."""
import datetime as dt
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
GATE_CHECK = "appsec-gate / result"
errors: list[str] = []

catalog = yaml.safe_load((ROOT / "catalog.yaml").read_text())
rulesets = {p.stem: json.loads(p.read_text()) for p in (ROOT / "rulesets").glob("*.json")}

for tier, cfg in catalog["tiers"].items():
    for rs in cfg["rulesets"]:
        if rs not in rulesets:
            errors.append(f"tier {tier}: unknown ruleset {rs}")

for repo, cfg in (catalog.get("repos") or {}).items():
    tier = (cfg or {}).get("tier", catalog["defaults"]["tier"])
    if tier not in catalog["tiers"]:
        errors.append(f"{repo}: unknown tier {tier}")
    extra = (cfg or {}).get("extra_checks", [])
    if not isinstance(extra, list) or not all(isinstance(c, str) and c for c in extra):
        errors.append(f"{repo}: extra_checks must be a list of check-run names")
    if GATE_CHECK in extra:
        errors.append(f"{repo}: '{GATE_CHECK}' is added automatically; remove it from extra_checks")
    if repo in (catalog.get("excluded") or {}):
        errors.append(f"{repo}: both governed and excluded")

tokens = catalog.get("tokens") or {}
for repo, cfg in (catalog.get("repos") or {}).items():
    owner = (cfg or {}).get("owner", catalog["owner"])
    if tokens and owner not in tokens:
        errors.append(f"{repo}: owner {owner} has no entry in `tokens`")

names = set()
for stem, rs in rulesets.items():
    if rs["name"] in names:
        errors.append(f"{stem}: duplicate ruleset name {rs['name']}")
    names.add(rs["name"])
    for rule in rs["rules"]:
        if rule["type"] == "required_status_checks":
            for check in rule["parameters"]["required_status_checks"]:
                # Only the stable gate check may be required. Scanner job names are free to change.
                if check["context"] != GATE_CHECK:
                    errors.append(f"{stem}: requires '{check['context']}'; only '{GATE_CHECK}' is allowed")
        if rule["type"] == "code_scanning" and rule.get("x-requires") != "code_scanning_configured":
            errors.append(f"{stem}: code_scanning rule must carry x-requires: code_scanning_configured")

sec = catalog.get("security") or {}
for level, items in sec.items():
    if level not in ("required", "best_effort"):
        errors.append(f"security: unknown level {level}")
    for key, val in (items or {}).items():
        if val not in ("enabled", "disabled"):
            errors.append(f"security.{level}.{key}: must be enabled or disabled")

today = dt.date.today()
for exc in catalog.get("exceptions") or []:
    for key in ("repo", "control", "reason", "owner", "expires"):
        if key not in exc:
            errors.append(f"exception {exc}: missing {key}")
    if exc.get("control") not in ("secrets", "sast", "dependencies", "iac", "*"):
        errors.append(f"exception {exc.get('repo')}: control must be secrets, sast, dependencies, iac or *")
    if exc.get("control") == "*" and not (exc.get("rule") or exc.get("path") or exc.get("package")):
        errors.append(f"exception {exc.get('repo')}: control '*' needs a rule, package or path to narrow it")
    unknown = set(exc) - {"repo", "control", "rule", "package", "path", "reason", "owner", "expires"}
    if unknown:
        errors.append(f"exception {exc.get('repo')}: unknown keys {sorted(unknown)}")
    exp = exc.get("expires")
    if isinstance(exp, str):
        exp = dt.date.fromisoformat(exp)
    if exp and (exp - today).days > 180:
        errors.append(f"exception {exc.get('repo')}/{exc.get('control')}: expiry more than 180 days out")

# The caller must keep the job id that the required check name depends on.
caller = yaml.safe_load((ROOT / "caller" / "appsec.yml").read_text())
if "appsec-gate" not in caller.get("jobs", {}):
    errors.append("caller/appsec.yml: job id must be 'appsec-gate'")
gate = yaml.safe_load((ROOT / ".github" / "workflows" / "gate.yml").read_text())
if gate["jobs"].get("result", {}).get("name") != "result":
    errors.append("gate.yml: aggregator job 'result' must keep name 'result'")

if errors:
    print("\n".join(f"::error::{e}" for e in errors))
    sys.exit(1)
print(f"OK: {len(catalog['repos'])} repos, {len(rulesets)} rulesets")
