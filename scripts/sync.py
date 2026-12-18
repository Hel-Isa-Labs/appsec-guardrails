#!/usr/bin/env python3
"""Apply AppSec rulesets from catalog.yaml to every governed repo and report drift.

Usage:
  python scripts/sync.py                 # check only: report drift, exit 1 if any
  python scripts/sync.py --apply         # create/update rulesets to match the catalog
  python scripts/sync.py --add-caller    # also open a PR adding/updating the caller workflow
  python scripts/sync.py --pin-actions   # also open a PR pinning every workflow action to a commit SHA
  python scripts/sync.py --repo NAME     # limit to one repo (canary)
  (with --apply, tiers that set `enable_codeql: true` also get CodeQL default setup turned on)

Needs GH_TOKEN: a fine-grained PAT scoped to the governed repos with
Administration (read/write), Contents (read/write), Pull requests (read/write), Workflows (read/write),
Code scanning alerts (read). Check mode only needs the read permissions.

Guardrails built in (lessons from earlier breakage):
  * The only required status check is "appsec-gate / result". It is only required
    once the caller workflow exists on the default branch, so a ruleset can never
    wait on a check that will not report.
  * Rules marked "x-requires": "code_scanning_configured" (e.g. CodeQL results) are
    only applied when code scanning is actually set up in that repo.
  * Expired exceptions in catalog.yaml are reported as findings.
  * The caller is written with the gate pinned to the commit SHA of GATE_TAG, so
    repos never run a moving tag (and CodeQL/Semgrep stop flagging it).
"""
from __future__ import annotations

import argparse
import base64
import copy
import datetime as dt
import json
import os
import re
import sys
import urllib.parse
from pathlib import Path

import requests
import yaml

ROOT = Path(__file__).resolve().parent.parent
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
GATE_CHECK = "appsec-gate / result"
CALLER_SRC = ROOT / "caller" / "appsec.yml"
DEFAULT_CALLER_PATH = ".github/workflows/appsec.yml"
PLATFORM_REPO = "Hel-Isa-Labs/appsec-guardrails"
GATE_TAG = "v2"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
# `uses: owner/repo[/path]@ref  # comment`, as a step or a reusable-workflow call.
USES_RE = re.compile(r"""^(?P<pre>\s*(?:-\s+)?uses:\s*)(?P<q>['"]?)(?P<target>[^@\s'"#]+)@(?P<ref>[^\s'"#]+)(?P=q)(?P<post>\s*(?:#.*)?)$""")


class GitHub:
    def __init__(self, token: str):
        self.token = token
        self.session = requests.Session()  # honours HTTPS_PROXY and REQUESTS_CA_BUNDLE

    def request(self, method: str, path: str, body: dict | None = None) -> tuple[int, object]:
        # Only ever talk to the configured GitHub API over HTTPS.
        api = urllib.parse.urlsplit(API)
        if api.scheme != "https" or not api.hostname:
            raise ValueError(f"GITHUB_API_URL must be an https URL, got {API!r}")
        url = path if path.startswith("http") else f"{API.rstrip('/')}{path}"
        target = urllib.parse.urlsplit(url)
        if target.scheme != "https" or target.netloc != api.netloc:
            raise ValueError(f"refusing non-GitHub-API URL: {url}")

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "appsec-guardrails-sync",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        resp = self.session.request(method, url, json=body, headers=headers, timeout=30)
        try:
            payload = resp.json() if resp.content else None
        except ValueError:
            payload = resp.text
        return resp.status_code, payload

    def get(self, path: str):
        return self.request("GET", path)


# ---------- desired state ----------

def resolve_commit(gh: "GitHub", repo_full: str, ref: str, cache: dict) -> str | None:
    """Commit SHA for a tag/branch of a (public or accessible) repo, or None."""
    key = f"{repo_full}@{ref}"
    if key not in cache:
        s, body = gh.get(f"/repos/{repo_full}/commits/{urllib.parse.quote(ref, safe='')}")
        cache[key] = body.get("sha") if s == 200 and isinstance(body, dict) else None
    return cache[key]


def render_caller(gate_sha: str | None) -> bytes:
    """caller/appsec.yml with the gate (and its scripts) pinned to the GATE_TAG commit."""
    text = CALLER_SRC.read_text()
    if gate_sha:
        text = text.replace(f"gate.yml@{GATE_TAG}\n", f"gate.yml@{gate_sha} # {GATE_TAG}\n")
        text = text.replace(f"platform-ref: {GATE_TAG}\n", f"platform-ref: {gate_sha} # {GATE_TAG}\n")
    return text.encode()


def pin_workflow(text: str, gh: "GitHub", cache: dict) -> tuple[str, list[str]]:
    """Rewrite `uses: x@tag` to `uses: x@<sha> # tag`. Returns (new_text, unresolved)."""
    out, unresolved = [], []
    for line in text.splitlines(keepends=True):
        body = line.rstrip("\r\n")
        m = USES_RE.match(body)
        if not m or m["target"].startswith(("./", "docker://")) or SHA_RE.match(m["ref"]):
            out.append(line)
            continue
        if m["target"].lower().startswith(PLATFORM_REPO.lower() + "/"):
            out.append(line)  # the caller is managed separately (render_caller)
            continue
        parts = m["target"].split("/")
        repo_full = "/".join(parts[:2])
        sha = resolve_commit(gh, repo_full, m["ref"], cache)
        if not sha:
            unresolved.append(f"{m['target']}@{m['ref']}")
            out.append(line)
            continue
        comment = m["post"].strip()
        keep = f" {comment}" if comment and comment != f"# {m['ref']}" else ""
        out.append(f"{m['pre']}{m['q']}{m['target']}@{sha}{m['q']} # {m['ref']}{keep}"
                   + line[len(body):])
    return "".join(out), unresolved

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
            elif not facts.get("gate_green"):
                checks = [c for c in checks if c["context"] != GATE_CHECK]
                notes.append(f"not requiring `{GATE_CHECK}` yet: it is not passing on the default branch")
            # Repo-specific CI from catalog.yaml (exact check-run names on the default branch).
            checks = checks + [{"context": c} for c in facts.get("extra_checks", [])]
            if not checks:
                continue
            rule["parameters"]["required_status_checks"] = checks
        kept.append(rule)
    rs["rules"] = kept
    return rs, notes


# ---------- live state ----------

def repo_facts(gh: GitHub, owner: str, repo: str, caller_path: str, caller_bytes: bytes) -> dict:
    status, meta = gh.get(f"/repos/{owner}/{repo}")
    if status != 200:
        return {"exists": False}
    default_branch = meta["default_branch"]
    status, body = gh.get(
        f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(caller_path)}?ref={default_branch}"
    )
    caller = status == 200
    # A caller copied from caller/appsec.yml must match it exactly (e.g. after the
    # platform repo moved owners). Custom caller paths are not compared.
    caller_current = caller
    if caller and caller_path == DEFAULT_CALLER_PATH and isinstance(body, dict):
        try:
            caller_current = base64.b64decode(body.get("content", "")) == caller_bytes
        except ValueError:
            caller_current = False

    code_scanning = False
    status, setup = gh.get(f"/repos/{owner}/{repo}/code-scanning/default-setup")
    if status == 200 and isinstance(setup, dict) and setup.get("state") == "configured":
        code_scanning = True
    else:
        status, analyses = gh.get(
            f"/repos/{owner}/{repo}/code-scanning/analyses?tool_name=CodeQL&per_page=1"
        )
        code_scanning = status == 200 and isinstance(analyses, list) and len(analyses) > 0

    disabled = []
    status, wf = gh.get(f"/repos/{owner}/{repo}/actions/workflows?per_page=100")
    if status == 200 and isinstance(wf, dict):
        disabled = [w["name"] for w in wf.get("workflows", []) if w.get("state", "active") != "active"]

    # Only require the gate once it has passed on the default branch. Otherwise
    # every PR in the repo would be blocked by pre-existing findings.
    gate_green = False
    if caller:
        s2, runs = gh.get(f"/repos/{owner}/{repo}/commits/{default_branch}/check-runs"
                          f"?check_name={urllib.parse.quote(GATE_CHECK)}&per_page=1")
        if s2 == 200 and isinstance(runs, dict) and runs.get("check_runs"):
            gate_green = runs["check_runs"][0].get("conclusion") == "success"

    return {
        "exists": True,
        "caller_current": caller_current,
        "gate_green": gate_green,
        "disabled_workflows": disabled,
        "default_branch": default_branch,
        "archived": meta.get("archived", False),
        "private": meta.get("private", False),
        "allow_auto_merge": meta.get("allow_auto_merge", False),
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


def delete_ruleset(gh: GitHub, owner: str, repo: str, live: dict, backup_dir: Path) -> str:
    backup_dir.mkdir(parents=True, exist_ok=True)
    (backup_dir / f"{repo}-{live['id']}-{live['name'].replace(' ', '_')}.json").write_text(json.dumps(live, indent=2))
    s, body = gh.request("DELETE", f"/repos/{owner}/{repo}/rulesets/{live['id']}")
    if s == 204:
        return f"deleted superseded ruleset `{live['name']}` (backup saved)"
    return f"FAILED to delete `{live['name']}` ({s}): {body}"


# Features GitHub only offers on public repos for Free-plan accounts.
PUBLIC_ONLY_FREE = {"secret_scanning", "secret_scanning_push_protection", "secret_scanning_validity_checks",
                    "secret_scanning_non_provider_patterns", "private_vulnerability_reporting"}

SA_KEYS = {"secret_scanning", "secret_scanning_push_protection", "dependabot_security_updates",
           "secret_scanning_validity_checks", "secret_scanning_non_provider_patterns"}


def security_state(gh: GitHub, owner: str, repo: str) -> dict[str, str]:
    """Current status of each security feature: 'enabled', 'disabled' or 'unknown'."""
    state: dict[str, str] = {}
    s, meta = gh.get(f"/repos/{owner}/{repo}")
    sa = (meta or {}).get("security_and_analysis") or {} if s == 200 else {}
    for key in SA_KEYS:
        state[key] = (sa.get(key) or {}).get("status", "unknown")
    s, _ = gh.get(f"/repos/{owner}/{repo}/vulnerability-alerts")
    state["vulnerability_alerts"] = {204: "enabled", 404: "disabled"}.get(s, "unknown")
    s, body = gh.get(f"/repos/{owner}/{repo}/private-vulnerability-reporting")
    state["private_vulnerability_reporting"] = (
        ("enabled" if body.get("enabled") else "disabled") if s == 200 and isinstance(body, dict) else "unknown")
    return state


def set_security(gh: GitHub, owner: str, repo: str, key: str, value: str) -> str:
    on = value == "enabled"
    if key in SA_KEYS:
        s, body = gh.request("PATCH", f"/repos/{owner}/{repo}",
                             {"security_and_analysis": {key: {"status": value}}})
    elif key == "vulnerability_alerts":
        s, body = gh.request("PUT" if on else "DELETE", f"/repos/{owner}/{repo}/vulnerability-alerts")
    elif key == "private_vulnerability_reporting":
        s, body = gh.request("PUT" if on else "DELETE", f"/repos/{owner}/{repo}/private-vulnerability-reporting")
    else:
        return f"FAILED unknown security setting {key}"
    if s in (200, 204):
        return f"{key} -> {value}"
    return f"FAILED {key} ({s}): {body}"


def enable_codeql(gh: GitHub, owner: str, repo: str) -> str:
    """Turn on CodeQL default setup. Takes a few minutes; the code_scanning rule
    is added on the next sync run, once the first analysis exists."""
    s, body = gh.request("PATCH", f"/repos/{owner}/{repo}/code-scanning/default-setup",
                         {"state": "configured", "query_suite": "default"})
    if s in (200, 202):
        return "CodeQL default setup enabled (rule added on next sync)"
    return f"FAILED to enable CodeQL default setup ({s}): {body}"


def _signed_commit(gh: GitHub, owner: str, repo: str, branch: str, head_oid: str,
                   files: dict[str, bytes], headline: str) -> tuple[bool, str]:
    """Commit files with GraphQL createCommitOnBranch.

    GitHub signs commits made this way (they show as Verified). REST contents-API
    commits made with a PAT are unsigned.
    """
    query = """
    mutation($input: CreateCommitOnBranchInput!) {
      createCommitOnBranch(input: $input) { commit { oid url } }
    }"""
    variables = {"input": {
        "branch": {"repositoryNameWithOwner": f"{owner}/{repo}", "branchName": branch},
        "message": {"headline": headline},
        "expectedHeadOid": head_oid,
        "fileChanges": {"additions": [{"path": p, "contents": base64.b64encode(c).decode()}
                                      for p, c in files.items()]},
    }}
    s, body = gh.request("POST", "/graphql", {"query": query, "variables": variables})
    if s != 200 or not isinstance(body, dict) or body.get("errors"):
        return False, f"{s}: {body.get('errors') if isinstance(body, dict) else body}"
    return True, body["data"]["createCommitOnBranch"]["commit"]["oid"]


def _file_at(gh: GitHub, owner: str, repo: str, path: str, ref: str) -> bytes | None:
    s, f = gh.get(f"/repos/{owner}/{repo}/contents/{urllib.parse.quote(path)}"
                  f"?ref={urllib.parse.quote(ref, safe='')}")
    if s != 200 or not isinstance(f, dict):
        return None
    return base64.b64decode(f.get("content", ""))


def open_bot_pr(gh: GitHub, owner: str, repo: str, base: str, branch: str, files: dict[str, bytes],
                headline: str, title: str, body: str) -> str:
    """Put `files` on bot-owned `branch` (one signed commit on top of base) and open a PR."""
    s, ref = gh.get(f"/repos/{owner}/{repo}/git/ref/heads/{base}")
    if s != 200:
        return f"FAILED to read {base} ({s})"
    base_sha = ref["object"]["sha"]
    qbranch = urllib.parse.quote(branch, safe="")

    # The bot owns this branch. Reuse it only if its tip is a verified commit
    # directly on the current base with exactly these files; otherwise reset it.
    s, tip = gh.get(f"/repos/{owner}/{repo}/commits/{qbranch}")
    if s == 200:
        verified = tip["commit"].get("verification", {}).get("verified", False)
        parents = [p["sha"] for p in tip.get("parents", [])]
        same = verified and parents == [base_sha] and all(
            _file_at(gh, owner, repo, p, branch) == c for p, c in files.items())
        if same:
            head_oid = None
        else:
            s, b = gh.request("PATCH", f"/repos/{owner}/{repo}/git/refs/heads/{branch}",
                              {"sha": base_sha, "force": True})
            if s != 200:
                return f"FAILED to reset branch ({s}): {b}"
            head_oid = base_sha
    else:
        s, b = gh.request("POST", f"/repos/{owner}/{repo}/git/refs",
                          {"ref": f"refs/heads/{branch}", "sha": base_sha})
        if s != 201:
            return f"FAILED to create branch ({s}): {b}"
        head_oid = base_sha

    if head_oid:
        ok, detail = _signed_commit(gh, owner, repo, branch, head_oid, files, headline)
        if not ok:
            return f"FAILED to commit ({detail})"

    s, pr = gh.request("POST", f"/repos/{owner}/{repo}/pulls",
                       {"title": title, "head": branch, "base": base, "body": body})
    if s == 201:
        return f"opened PR {pr['html_url']}"
    if s == 422:
        return "PR already open (signed commit in place)"
    return f"FAILED to open PR ({s}): {pr}"


def open_caller_pr(gh: GitHub, owner: str, repo: str, base: str, caller_path: str, caller: bytes) -> str:
    return open_bot_pr(
        gh, owner, repo, base, "appsec-guardrails/add-caller", {caller_path: caller},
        f"ci: add or update central AppSec gate ({GATE_TAG})",
        f"ci: add or update central AppSec gate caller ({GATE_TAG})",
        "Adds or updates the caller for the central AppSec gate from "
        f"[{PLATFORM_REPO}](https://github.com/{PLATFORM_REPO}), generated from its `caller/appsec.yml`, "
        f"with the gate pinned to the `{GATE_TAG}` commit.\n\n"
        "Gate v2: only findings a PR introduces can block, one summary comment per PR, and "
        "Dependabot patch/minor updates merge themselves once checks pass.\n\n"
        f"Once green on the default branch, rulesets require the `{GATE_CHECK}` check on PRs.")


def open_pin_pr(gh: GitHub, owner: str, repo: str, base: str, skip: set[str], cache: dict) -> str:
    s, items = gh.get(f"/repos/{owner}/{repo}/contents/.github/workflows?ref={urllib.parse.quote(base)}")
    if s != 200 or not isinstance(items, list):
        return "no workflows"
    changed, unresolved = {}, []
    for it in items:
        path = it.get("path", "")
        if path in skip or not path.endswith((".yml", ".yaml")):
            continue
        raw = _file_at(gh, owner, repo, path, base)
        if raw is None:
            continue
        text = raw.decode("utf-8", errors="replace")
        new, bad = pin_workflow(text, gh, cache)
        unresolved += bad
        if new != text:
            changed[path] = new.encode()
    note = f" (could not resolve: {', '.join(sorted(set(unresolved)))})" if unresolved else ""
    if not changed:
        return "all actions already pinned" + note
    return open_bot_pr(
        gh, owner, repo, base, "appsec-guardrails/pin-actions", changed,
        "ci: pin GitHub Actions to commit SHAs",
        "ci: pin GitHub Actions to commit SHAs",
        "Pins every `uses:` in the workflows to the commit SHA its tag points to today, keeping the "
        "tag as a comment (`@<sha> # v4`). A tag can be moved to malicious code; a SHA cannot. "
        "Dependabot keeps these SHAs up to date.\n\n"
        f"Opened by [{PLATFORM_REPO}](https://github.com/{PLATFORM_REPO}) sync. "
        "Clears Semgrep `github-actions-mutable-action-tag`.") + note


# ---------- main ----------

def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--apply", action="store_true", help="create/update rulesets")
    ap.add_argument("--add-caller", action="store_true", help="open PRs adding/updating the caller workflow")
    ap.add_argument("--pin-actions", action="store_true", help="open PRs pinning workflow actions to SHAs")
    ap.add_argument("--repo", help="only this repo")
    ap.add_argument("--report", help="write markdown report to this file")
    ap.add_argument("--backup-dir", default="ruleset-backups", help="where deleted rulesets are saved")
    args = ap.parse_args()

    catalog = load_catalog()
    default_owner = catalog["owner"]
    fallback = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN", "")
    clients: dict[str, GitHub] = {}

    def client_for(owner: str) -> GitHub:
        if owner not in clients:
            env = (catalog.get("tokens") or {}).get(owner, "")
            clients[owner] = GitHub(os.environ.get(env, "") or fallback)
        return clients[owner]

    caller_path = catalog["defaults"]["caller_path"]
    today = dt.date.today()

    lines = [f"# AppSec guardrails sync report ({today.isoformat()})", ""]
    drift = 0

    ref_cache: dict[str, str | None] = {}
    platform_owner = PLATFORM_REPO.split("/")[0]
    gate_sha = resolve_commit(client_for(platform_owner), PLATFORM_REPO, GATE_TAG, ref_cache)
    if gate_sha:
        lines.append(f"Gate `{GATE_TAG}` = `{gate_sha[:12]}`; callers are pinned to it.")
    else:
        drift += 1
        lines.append(f"- :x: tag `{GATE_TAG}` not found in {PLATFORM_REPO}; callers would use the moving tag")
    caller_bytes = render_caller(gate_sha)
    lines.append("")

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
        owner = cfg.get("owner", default_owner)
        gh = client_for(owner)
        repo_caller_path = cfg.get("caller_path", caller_path)
        facts = repo_facts(gh, owner, repo, repo_caller_path, caller_bytes)
        lines.append(f"## {owner}/{repo} ({tier})")
        if not facts["exists"]:
            drift += 1
            lines += ["- :x: repo not found or token has no access", ""]
            continue
        if facts["archived"]:
            lines += ["- archived, skipped", ""]
            continue

        facts["extra_checks"] = cfg.get("extra_checks", [])
        lines.append(f"- caller workflow: {'yes' if facts['caller'] else 'MISSING'}")
        if facts["caller"] and not facts["gate_green"]:
            drift += 1
            lines.append(f"- :x: `{GATE_CHECK}` is not passing on the default branch (fix findings, then it becomes required)")
        if facts["disabled_workflows"]:
            # A disabled workflow never reports, so any check it provides blocks every PR.
            drift += 1
            lines.append(f"- :x: disabled workflows: {', '.join(facts['disabled_workflows'])}")
        lines.append(f"- code scanning configured: {'yes' if facts['code_scanning'] else 'no'}")
        if facts["caller"] and not facts["caller_current"]:
            lines.append(f"- :warning: caller workflow is outdated (differs from caller/appsec.yml @ {GATE_TAG})")
        if not facts["caller"] or not facts["caller_current"]:
            drift += 1
            if args.add_caller and gate_sha:
                lines.append(f"- caller: {open_caller_pr(gh, owner, repo, facts['default_branch'], caller_path, caller_bytes)}")
        if args.pin_actions:
            lines.append(f"- pin actions: {open_pin_pr(gh, owner, repo, facts['default_branch'], {repo_caller_path}, ref_cache)}")

        free_private = facts["private"] and catalog.get("plan", "free") == "free"
        if free_private:
            lines.append("- info: private repo on the Free plan: rulesets, secret scanning and "
                         "private vulnerability reporting are unavailable here, skipped")
        sec = catalog.get("security") or {}
        if sec:
            current = security_state(gh, owner, repo)
            for level in ("required", "best_effort"):
                for key, want in (sec.get(level) or {}).items():
                    if free_private and key in PUBLIC_ONLY_FREE:
                        continue
                    have = current.get(key, "unknown")
                    if have == want:
                        continue
                    if args.apply:
                        result = set_security(gh, owner, repo, key, want)
                        if level == "best_effort" and result.startswith("FAILED"):
                            result = f"not available here ({result[7:]})"
                        lines.append(f"- security: {result}")
                    elif level == "required":
                        drift += 1
                        lines.append(f"- :warning: security: `{key}` is {have}, want {want}")
                    else:
                        lines.append(f"- info: security: `{key}` is {have} (best effort)")

        # Dependabot patch/minor PRs use auto-merge (see caller/appsec.yml).
        if not facts["allow_auto_merge"] and not free_private:
            if args.apply:
                s_, b_ = gh.request("PATCH", f"/repos/{owner}/{repo}", {"allow_auto_merge": True})
                lines.append("- auto-merge: enabled" if s_ == 200 else f"- auto-merge: FAILED ({s_}): {b_}")
            else:
                drift += 1
                lines.append("- :warning: `Allow auto-merge` is off (Dependabot auto-merge needs it)")

        if args.apply and catalog["tiers"][tier].get("enable_codeql") and not facts["code_scanning"]:
            lines.append(f"- code scanning: {enable_codeql(gh, owner, repo)}")

        if free_private:
            lines.append("")
            continue

        live = live_rulesets(gh, owner, repo)
        all_in_sync = True
        for rs_name in catalog["tiers"][tier]["rulesets"]:
            desired, notes = render(load_ruleset(rs_name), facts)
            for n in notes:
                lines.append(f"- note ({desired['name']}): {n}")
            if not desired["rules"]:
                # Nothing applicable yet (e.g. CodeQL not set up); don't create an empty ruleset.
                lines.append(f"- note: `{desired['name']}` has no applicable rules yet, skipped")
                continue
            problems = diff_ruleset(desired, live.get(desired["name"]))
            if not problems:
                lines.append(f"- :white_check_mark: `{desired['name']}` in sync")
                continue
            drift += 1
            lines.append(f"- :warning: `{desired['name']}`: {', '.join(problems)}")
            if args.apply:
                result = apply_ruleset(gh, owner, repo, desired, live.get(desired["name"]))
                lines.append(f"  - {result}")
                if result.startswith("FAILED"):
                    all_in_sync = False
            else:
                all_in_sync = False

        managed = {load_ruleset(n)["name"] for n in catalog["tiers"][tier]["rulesets"]}
        replaces = set(cfg.get("replaces", catalog["defaults"].get("replaces", [])))
        for other in sorted(live.keys() - managed):
            if other in replaces:
                if args.apply and all_in_sync:
                    lines.append(f"- {delete_ruleset(gh, owner, repo, live[other], Path(args.backup_dir))}")
                else:
                    drift += 1
                    lines.append(f"- :warning: superseded ruleset `{other}` still present (removed on apply once catalog rulesets are live)")
            else:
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
