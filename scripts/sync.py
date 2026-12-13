#!/usr/bin/env python3
"""Apply AppSec rulesets from catalog.yaml to every governed repo and report drift.

Usage:
  python scripts/sync.py                 # check only: report drift, exit 1 if any
  python scripts/sync.py --apply         # create/update rulesets to match the catalog
  python scripts/sync.py --add-caller    # also open a PR adding the caller workflow where missing
  python scripts/sync.py --repo NAME     # limit to one repo (canary)
  (with --apply, tiers that set `enable_codeql: true` also get CodeQL default setup turned on)

Needs GH_TOKEN: a fine-grained PAT scoped to the governed repos with
Administration (read/write), Contents (read/write), Pull requests (read/write),
Code scanning alerts (read). Check mode only needs the read permissions.

Guardrails built in (lessons from earlier breakage):
  * The only required status check is "appsec-gate / result". It is only required
    once the caller workflow exists on the default branch, so a ruleset can never
    wait on a check that will not report.
  * Rules marked "x-requires": "code_scanning_configured" (e.g. CodeQL results) are
    only applied when code scanning is actually set up in that repo.
  * Expired exceptions in catalog.yaml are reported as findings.
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import http.client
import json
import os
import ssl
import sys
import urllib.parse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
GATE_CHECK = "appsec-gate / result"
CALLER_SRC = ROOT / "caller" / "appsec.yml"


class GitHub:
    def __init__(self, token: str):
        self.token = token

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        # http.client.HTTPSConnection can only speak HTTPS to the GitHub API host,
        # so no caller-supplied value can turn this into a file:// or other-scheme read.
        api = urllib.parse.urlsplit(API)
        if api.scheme != "https" or not api.hostname:
            raise ValueError(f"GITHUB_API_URL must be an https URL, got {API!r}")
        if path.startswith("http"):
            target = urllib.parse.urlsplit(path)
            if target.scheme != "https" or target.netloc != api.netloc:
                raise ValueError(f"refusing non-GitHub-API URL: {path}")
            path = target.path + (f"?{target.query}" if target.query else "")
        else:
            path = api.path.rstrip("/") + path

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "appsec-guardrails-sync",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            headers["Content-Type"] = "application/json"

        conn = self._connect(api.hostname, api.port or 443)
        try:
            conn.request(method, path, body=data, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
        finally:
            conn.close()
        try:
            payload = json.loads(raw) if raw else None
        except json.JSONDecodeError:
            payload = raw.decode(errors="replace")
        return resp.status, payload

    @staticmethod
    def _connect(host: str, port: int) -> http.client.HTTPSConnection:
        ctx = ssl.create_default_context(cafile=os.environ.get("SSL_CERT_FILE"))
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        if proxy:
            # CONNECT through the proxy; TLS to the API host starts after the tunnel is up.
            p = urllib.parse.urlsplit(proxy)
            conn = http.client.HTTPSConnection(p.hostname, p.port or 3128, timeout=30, context=ctx)
            conn.set_tunnel(host, port)
            return conn
        return http.client.HTTPSConnection(host, port, timeout=30, context=ctx)

    def get(self, path: str):
        return self.request("GET", path)


# ---------- desired state ----------

def load_catalog() -> dict:
    return yaml.safe_load((ROOT / "catalog.yaml").read_text())


def load_ruleset(name: str) -> dict:
    return json.loads((ROOT / "rulesets" / f"{name}.json").read_text())


def render(ruleset: dict, facts: dict) -> tuple[dict, list[str]]:
    """Drop rules whose preconditions are not met; return (ruleset, notes)."""
    rs = copy.deepcopy(ruleset)
    notes: list[str] = []
    kept = []
    for rule in rs["rules"]:
        req = rule.pop("x-requires", None)
        if req == "code_scanning_configured" and not facts["code_scanning"]:
            notes.append(f"skipped rule `{rule['type']}`: code scanning not configured")
            continue
        if rule["type"] == "required_status_checks":
            checks = rule["parameters"]["required_status_checks"]
            if not facts["caller"]:
                checks = [c for c in checks if c["context"] != GATE_CHECK]
                notes.append(f"not requiring `{GATE_CHECK}`: caller workflow missing")
            if not checks:
                continue
            rule["parameters"]["required_status_checks"] = checks
        kept.append(rule)
    rs["rules"] = kept
    return rs, notes


# ---------- live state ----------

def repo_facts(gh: GitHub, owner: str, repo: str, caller_path: str) -> dict:
    status, meta = gh.get(f"/repos/{owner}/{repo}")
    if status != 200:
        return {"exists": False}
    default_branch = meta["default_branch"]
    status, _ = gh.get(
        f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(caller_path)}?ref={default_branch}"
    )
    caller = status == 200

    code_scanning = False
    status, setup = gh.get(f"/repos/{owner}/{repo}/code-scanning/default-setup")
    if status == 200 and isinstance(setup, dict) and setup.get("state") == "configured":
        code_scanning = True
    else:
        status, analyses = gh.get(
            f"/repos/{owner}/{repo}/code-scanning/analyses?tool_name=CodeQL&per_page=1"
        )
        code_scanning = status == 200 and isinstance(analyses, list) and len(analyses) > 0

    return {
        "exists": True,
        "default_branch": default_branch,
        "archived": meta.get("archived", False),
        "caller": caller,
        "code_scanning": code_scanning,
    }


def live_rulesets(gh: GitHub, owner: str, repo: str) -> dict[str, dict]:
    status, items = gh.get(f"/repos/{owner}/{repo}/rulesets?includes_parents=false&per_page=100")
    if status != 200:
        return {}
    out = {}
    for item in items:
        s, detail = gh.get(f"/repos/{owner}/{repo}/rulesets/{item['id']}")
        if s == 200:
            out[detail["name"]] = detail
    return out


def subset(desired, live) -> bool:
    """True if every key/value in desired is present in live (lists matched by content)."""
    if isinstance(desired, dict):
        return isinstance(live, dict) and all(k in live and subset(v, live[k]) for k, v in desired.items())
    if isinstance(desired, list):
        if not isinstance(live, list) or len(desired) != len(live):
            return False
        remaining = list(live)
        for d in desired:
            match = next((i for i, l in enumerate(remaining) if subset(d, l)), None)
            if match is None:
                return False
            remaining.pop(match)
        return True
    return desired == live


def diff_ruleset(desired: dict, live: dict | None) -> list[str]:
    if live is None:
        return ["missing"]
    problems = []
    for key in ("enforcement", "target", "conditions", "bypass_actors"):
        if not subset(desired[key], live.get(key)):
            problems.append(f"`{key}` differs")
    live_rules = {r["type"]: r for r in live.get("rules", [])}
    want_rules = {r["type"]: r for r in desired["rules"]}
    for t, rule in want_rules.items():
        if t not in live_rules:
            problems.append(f"rule `{t}` missing")
        elif not subset(rule, live_rules[t]):
            problems.append(f"rule `{t}` differs")
    for t in live_rules.keys() - want_rules.keys():
        problems.append(f"extra rule `{t}` not in catalog")
    return problems


# ---------- actions ----------

def apply_ruleset(gh: GitHub, owner: str, repo: str, desired: dict, live: dict | None) -> str:
    if live is None:
        status, body = gh.request("POST", f"/repos/{owner}/{repo}/rulesets", desired)
        verb = "created"
    else:
        status, body = gh.request("PUT", f"/repos/{owner}/{repo}/rulesets/{live['id']}", desired)
        verb = "updated"
    if status not in (200, 201):
        return f"FAILED to apply ({status}): {body}"
    return verb


def enable_codeql(gh: GitHub, owner: str, repo: str) -> str:
    """Turn on CodeQL default setup. Takes a few minutes; the code_scanning rule
    is added on the next sync run, once the first analysis exists."""
    s, body = gh.request("PATCH", f"/repos/{owner}/{repo}/code-scanning/default-setup",
                         {"state": "configured", "query_suite": "default"})
    if s in (200, 202):
        return "CodeQL default setup enabled (rule added on next sync)"
    return f"FAILED to enable CodeQL default setup ({s}): {body}"


def open_caller_pr(gh: GitHub, owner: str, repo: str, base: str, caller_path: str) -> str:
    branch = "appsec-guardrails/add-caller"
    s, ref = gh.get(f"/repos/{owner}/{repo}/git/ref/heads/{base}")
    if s != 200:
        return f"FAILED to read {base} ({s})"
    s, _ = gh.request("POST", f"/repos/{owner}/{repo}/git/refs",
                      {"ref": f"refs/heads/{branch}", "sha": ref["object"]["sha"]})
    if s not in (201, 422):  # 422: branch already exists
        return f"FAILED to create branch ({s})"
    content = base64.b64encode(CALLER_SRC.read_bytes()).decode()
    s, body = gh.request("PUT", f"/repos/{owner}/{repo}/contents/{caller_path}", {
        "message": "ci: add central AppSec gate (appsec-guardrails)",
        "content": content,
        "branch": branch,
    })
    if s not in (200, 201, 422):
        return f"FAILED to commit caller ({s}): {body}"
    s, pr = gh.request("POST", f"/repos/{owner}/{repo}/pulls", {
        "title": "ci: add central AppSec gate",
        "head": branch,
        "base": base,
        "body": (
            "Adds the caller for the central AppSec gate from "
            f"[{owner}/appsec-guardrails](https://github.com/{owner}/appsec-guardrails).\n\n"
            f"Once merged, rulesets will require the `{GATE_CHECK}` check on PRs."
        ),
    })
    if s == 201:
        return f"opened PR {pr['html_url']}"
    if s == 422:
        return "caller PR already open"
    return f"FAILED to open PR ({s}): {pr}"


# ---------- main ----------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="create/update rulesets")
    ap.add_argument("--add-caller", action="store_true", help="open PRs adding the caller workflow")
    ap.add_argument("--repo", help="only this repo")
    ap.add_argument("--report", help="write markdown report to this file")
    args = ap.parse_args()

    token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN", "")
    gh = GitHub(token)
    catalog = load_catalog()
    owner = catalog["owner"]
    caller_path = catalog["defaults"]["caller_path"]
    today = dt.date.today()

    lines = [f"# AppSec guardrails sync report ({today.isoformat()})", ""]
    drift = 0

    for exc in catalog.get("exceptions") or []:
        expires = exc["expires"]
        if isinstance(expires, str):
            expires = dt.date.fromisoformat(expires)
        if expires < today:
            drift += 1
            lines.append(f"- :x: exception expired: `{exc['repo']}` / `{exc['control']}` (expired {expires})")

    for repo, cfg in (catalog.get("repos") or {}).items():
        if args.repo and repo != args.repo:
            continue
        cfg = cfg or {}
        tier = cfg.get("tier", catalog["defaults"]["tier"])
        facts = repo_facts(gh, owner, repo, caller_path)
        lines.append(f"## {repo} ({tier})")
        if not facts["exists"]:
            drift += 1
            lines += ["- :x: repo not found or token has no access", ""]
            continue
        if facts["archived"]:
            lines += ["- archived, skipped", ""]
            continue

        lines.append(f"- caller workflow: {'yes' if facts['caller'] else 'MISSING'}")
        lines.append(f"- code scanning configured: {'yes' if facts['code_scanning'] else 'no'}")
        if not facts["caller"]:
            drift += 1
            if args.add_caller:
                lines.append(f"- caller: {open_caller_pr(gh, owner, repo, facts['default_branch'], caller_path)}")

        if args.apply and catalog["tiers"][tier].get("enable_codeql") and not facts["code_scanning"]:
            lines.append(f"- code scanning: {enable_codeql(gh, owner, repo)}")

        live = live_rulesets(gh, owner, repo)
        for rs_name in catalog["tiers"][tier]["rulesets"]:
            desired, notes = render(load_ruleset(rs_name), facts)
            for n in notes:
                lines.append(f"- note ({desired['name']}): {n}")
            problems = diff_ruleset(desired, live.get(desired["name"]))
            if not problems:
                lines.append(f"- :white_check_mark: `{desired['name']}` in sync")
                continue
            drift += 1
            lines.append(f"- :warning: `{desired['name']}`: {', '.join(problems)}")
            if args.apply:
                lines.append(f"  - {apply_ruleset(gh, owner, repo, desired, live.get(desired['name']))}")

        managed = {load_ruleset(n)["name"] for n in catalog["tiers"][tier]["rulesets"]}
        for other in sorted(live.keys() - managed):
            lines.append(f"- info: unmanaged ruleset `{other}` exists (review and fold into catalog or delete)")
        lines.append("")

    failed = sum(1 for l in lines if "FAILED" in l)
    lines.append(f"**Findings: {drift}**" + (f" · **Apply failures: {failed}**" if failed else ""))
    report = "\n".join(lines)
    print(report)
    if args.report:
        Path(args.report).write_text(report + "\n")
    if args.apply:
        return 1 if failed else 0
    return 1 if drift else 0


if __name__ == "__main__":
    sys.exit(main())
