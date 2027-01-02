#!/usr/bin/env python3
"""Normalize one scanner's output and decide what blocks the PR.

v2 rules (see docs/v2.md):
  * Only NEW findings block: a finding blocks if it is not also present on the
    PR's base commit. Existing findings are reported, never blocking.
  * Dependencies block only when a fixed version exists (otherwise there is
    nothing the author can do; Dependabot alerts keep tracking it). With
    --block-unfixed (Dependabot PRs, which can merge themselves) a new one
    blocks even without a fix.
  * Findings matching an active exception in catalog.yaml never block.
    Expired exceptions are ignored and called out in the summary.
  * On push / schedule (no base), nothing blocks unless --block-without-base.

Usage:
  evaluate.py --tool semgrep --head head.json [--base base.json]
              --catalog catalog.yaml --repo NAME --out findings.json
Exit code: 1 if any finding blocks, else 0.
Only the standard library and PyYAML (preinstalled on GitHub runners) are used.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import json
import re
import sys
from pathlib import Path

CONTROL = {"gitleaks": "secrets", "semgrep": "sast", "osv": "dependencies", "trivy": "iac"}


# ---------------------------------------------------------------- parsers
def _load(path: str | None):
    if not path:
        return None
    p = Path(path)
    if not p.exists() or p.stat().st_size == 0:
        return None
    return json.loads(p.read_text())


def _matched_code(src: str | None, path: str, start: int | None, end: int | None) -> str:
    """Semgrep OSS hides `extra.lines` ("requires login"), so read the code ourselves."""
    if not src or not start:
        return ""
    try:
        text = Path(src, path).read_text(errors="replace").splitlines()
    except OSError:
        return ""
    return " ".join(" ".join(text[start - 1:(end or start)]).split())


def parse_semgrep(data, src=None) -> list[dict]:
    out = []
    for r in (data or {}).get("results", []):
        extra = r.get("extra", {})
        lines = _matched_code(src, r["path"], r.get("start", {}).get("line"), r.get("end", {}).get("line"))
        rule = r["check_id"]
        out.append({
            "rule": rule,
            "short": rule.rsplit(".", 1)[-1],
            "path": r["path"],
            "line": r.get("start", {}).get("line"),
            "severity": {"ERROR": "high", "WARNING": "medium"}.get(extra.get("severity", ""), "low"),
            "title": (extra.get("message") or "").strip().split("\n")[0][:300],
            # Line numbers shift between base and head; the matched code does not.
            "key": f"{rule}|{r['path']}|{lines}",
        })
    return out


def parse_gitleaks(data, src=None) -> list[dict]:
    out = []
    for r in data or []:
        out.append({
            "rule": r.get("RuleID", "secret"),
            "short": r.get("RuleID", "secret"),
            "path": r.get("File"),
            "line": r.get("StartLine"),
            "severity": "critical",
            "title": f"{r.get('Description', 'Secret')} in commit {str(r.get('Commit', ''))[:8]}",
            "key": f"{r.get('RuleID')}|{r.get('File')}|{r.get('Fingerprint') or r.get('Commit')}",
        })
    return out


def _cvss_to_level(score) -> str:
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "unknown"
    return "critical" if s >= 9 else "high" if s >= 7 else "medium" if s >= 4 else "low"


def _vkey(v: str):
    return tuple(int(x) if x.isdigit() else x for x in re.split(r"[.\-+]", v))


def _newer(a: str, b: str) -> bool:
    try:
        return _vkey(a) > _vkey(b)
    except TypeError:
        return a != b


def parse_osv(data, src=None) -> list[dict]:
    out = []
    for res in (data or {}).get("results", []):
        source_path = res.get("source", {}).get("path", "")
        for pkg in res.get("packages", []):
            p = pkg.get("package", {})
            name, eco, ver = p.get("name", ""), p.get("ecosystem", ""), p.get("version", "")
            vulns = {v["id"]: v for v in pkg.get("vulnerabilities", [])}
            groups = pkg.get("groups") or [{"ids": [i]} for i in vulns]
            for g in groups:
                ids = g.get("ids") or []
                fixed: set[str] = set()
                for vid in ids:
                    for aff in vulns.get(vid, {}).get("affected", []):
                        if aff.get("package", {}).get("name", "").lower() != name.lower():
                            continue
                        for rng in aff.get("ranges", []):
                            for ev in rng.get("events", []):
                                if "fixed" in ev:
                                    fixed.add(ev["fixed"])
                candidates = sorted((f for f in fixed if _newer(f, ver)), key=_vkey) if ver else sorted(fixed)
                vid = sorted(ids, key=lambda i: (not i.startswith("GHSA"), i))[0] if ids else "unknown"
                summary = next((vulns[i].get("summary") for i in ids if vulns.get(i, {}).get("summary")), "")
                out.append({
                    "rule": vid,
                    "short": vid,
                    "path": re.sub(r"^/(src|base)/", "", source_path),
                    "line": None,
                    "package": name,
                    "ecosystem": eco,
                    "version": ver,
                    "severity": _cvss_to_level(g.get("max_severity")),
                    "title": f"{name} {ver}: {summary or vid}"[:300],
                    "fixable": bool(candidates),
                    "fix": f"upgrade {name} to {candidates[0]}" if candidates else "no fixed version yet",
                    # Version is left out on purpose: bumping to a still-vulnerable
                    # version is not a new finding.
                    "key": f"{eco}|{name.lower()}|{'|'.join(sorted(ids))}",
                })
    return out


def parse_trivy(data, src=None) -> list[dict]:
    out = []
    for res in (data or {}).get("Results", []) or []:
        target = res.get("Target", "")
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status") != "FAIL":
                continue
            line = (m.get("CauseMetadata") or {}).get("StartLine")
            out.append({
                "rule": m.get("ID") or m.get("AVDID"),
                "short": m.get("ID") or m.get("AVDID"),
                "path": target,
                "line": line,
                "severity": (m.get("Severity") or "unknown").lower(),
                "title": m.get("Title") or m.get("Message", ""),
                "fix": m.get("Resolution", ""),
                "key": f"{m.get('ID') or m.get('AVDID')}|{target}|{m.get('Message', '')}",
            })
    return out


PARSERS = {"semgrep": parse_semgrep, "gitleaks": parse_gitleaks, "osv": parse_osv, "trivy": parse_trivy}


# ------------------------------------------------------------ exceptions
def load_exceptions(catalog_path: str | None, repo: str, today: dt.date):
    if not catalog_path or not Path(catalog_path).exists():
        return [], []
    import yaml  # PyYAML ships with GitHub-hosted runners

    catalog = yaml.safe_load(Path(catalog_path).read_text()) or {}
    active, expired = [], []
    for exc in catalog.get("exceptions") or []:
        if exc.get("repo") not in (repo, "*"):
            continue
        exp = exc.get("expires")
        exp = dt.date.fromisoformat(exp) if isinstance(exp, str) else exp
        (active if exp and exp >= today else expired).append(exc)
    return active, expired


def match_exception(f: dict, control: str, excs: list[dict]):
    for e in excs:
        if e.get("control") not in (control, "*"):
            continue
        if e.get("rule") and not (fnmatch.fnmatch(f["rule"], e["rule"]) or fnmatch.fnmatch(f["short"], e["rule"])):
            continue
        if e.get("package") and e["package"].lower() != (f.get("package") or "").lower():
            continue
        if e.get("path") and not fnmatch.fnmatch(f.get("path") or "", e["path"]):
            continue
        return e
    return None


# ------------------------------------------------------------------ main
def evaluate(tool, head, base, has_base, active, block_without_base, block_unfixed=False):
    control = CONTROL[tool]
    base_keys = {f["key"] for f in base} if has_base else set()
    seen, findings = set(), []
    for f in head:
        if f["key"] in seen:
            continue
        seen.add(f["key"])
        f["tool"] = tool
        f["control"] = control
        f["new"] = has_base and f["key"] not in base_keys
        exc = match_exception(f, control, active)
        f["suppressed"] = {k: str(exc.get(k)) for k in ("reason", "owner", "expires")} if exc else None
        reasons = []
        if not has_base and not block_without_base:
            reasons.append("no base to compare (push/schedule run): report only")
        elif has_base and not f["new"]:
            reasons.append("already on base branch")
        if exc:
            reasons.append("accepted in catalog.yaml")
        if tool == "osv" and not f.get("fixable") and not (block_unfixed and f["new"]):
            reasons.append("no fixed version yet")
        f["blocking"] = not reasons
        f["why_not_blocking"] = "; ".join(reasons)
        findings.append(f)
    return findings


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--tool", required=True, choices=sorted(PARSERS))
    ap.add_argument("--head", required=True)
    ap.add_argument("--base")
    ap.add_argument("--head-src", default=".", help="checkout the head scan ran on")
    ap.add_argument("--base-src", help="checkout the base scan ran on")
    ap.add_argument("--catalog")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--block-without-base", action="store_true")
    ap.add_argument("--block-unfixed", action="store_true",
                    help="new dependency findings block even when no fixed version exists")
    ap.add_argument("--today", help="override date (tests)")
    a = ap.parse_args()

    today = dt.date.fromisoformat(a.today) if a.today else dt.date.today()
    parse = PARSERS[a.tool]
    head = parse(_load(a.head), a.head_src)
    has_base = bool(a.base) and Path(a.base).exists()
    base = parse(_load(a.base), a.base_src) if has_base else []
    active, expired = load_exceptions(a.catalog, a.repo, today)
    findings = evaluate(a.tool, head, base, has_base, active, a.block_without_base, a.block_unfixed)

    blocking = [f for f in findings if f["blocking"]]
    Path(a.out).write_text(json.dumps({
        "tool": a.tool,
        "control": CONTROL[a.tool],
        "compared_to_base": has_base,
        "expired_exceptions": [{k: str(v) for k, v in e.items()} for e in expired
                               if e.get("control") in (CONTROL[a.tool], "*")],
        "findings": findings,
    }, indent=2))

    print(f"{a.tool}: {len(findings)} finding(s), {len(blocking)} blocking"
          + ("" if has_base else " (no base: report only)"))
    for f in blocking:
        loc = f"{f['path']}:{f['line']}" if f.get("line") else f.get("path", "")
        print(f"::error file={f.get('path') or ''},line={f.get('line') or 1}::[{f['short']}] {f['title']} ({loc})")
    return 1 if blocking else 0


if __name__ == "__main__":
    sys.exit(main())
