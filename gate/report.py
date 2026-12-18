#!/usr/bin/env python3
"""Build the single AppSec PR comment (and job summary) from all findings.

Usage: report.py --findings DIR --out comment.md [--run-url URL]
The first line is a hidden marker so the workflow can update one comment
instead of adding a new one on every push.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

MARKER = "<!-- appsec-gate-v2 -->"
ORDER = ["secrets", "sast", "dependencies", "iac"]
ICON = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "⚪", "unknown": "⚪"}
TRIAGE_ICON = {"imported": "⚠️", "likely real": "⚠️", "not imported": "💤",
               "likely false positive": "💤", "unsure": "❔", "not triaged": "❔", "not checked": "❔"}
MAX_ROWS = 25


def _md(s) -> str:
    return str(s or "").replace("|", "\\|").replace("\n", " ")


def _row(f: dict) -> str:
    loc = f"`{_md(f.get('path'))}{':' + str(f['line']) if f.get('line') else ''}`"
    fix = _md(f.get("fix")) if f.get("fix") else ""
    tri = f.get("triage")
    tri_s = f"{TRIAGE_ICON.get(tri['label'], '')} {tri['label']}: {_md(tri.get('detail'))}" if tri else ""
    return (f"| {ICON.get(f.get('severity'), '⚪')} {_md(f.get('severity'))} | {f['control']} | "
            f"`{_md(f['short'])}` | {_md(f['title'])[:160]} | {loc} | {fix} | {tri_s} |")


def build(docs: list[dict], run_url: str | None) -> str:
    docs.sort(key=lambda d: ORDER.index(d["control"]) if d["control"] in ORDER else 99)
    allf = [f for d in docs for f in d["findings"]]
    blocking = [f for f in allf if f["blocking"]]
    new_ok = [f for f in allf if f.get("new") and not f["blocking"]]
    existing = [f for f in allf if not f.get("new") and not f["blocking"]]
    compared = any(d.get("compared_to_base") for d in docs)

    out = [MARKER]
    if blocking:
        out.append(f"## ❌ AppSec gate: {len(blocking)} new finding(s) to fix")
    else:
        out.append("## ✅ AppSec gate: no new blocking findings")
    if compared:
        out.append("Only findings **introduced by this PR** can block. "
                   "Findings that already exist on the base branch are listed below for context and do not block.")
    else:
        out.append("No base commit to compare against, so this run reports only.")

    head = "| Severity | Area | Rule | Finding | Where | Fix | Triage |\n|---|---|---|---|---|---|---|"
    if blocking:
        out += ["", "### Must fix (new in this PR)", head] + [_row(f) for f in blocking[:MAX_ROWS]]
        if len(blocking) > MAX_ROWS:
            out.append(f"\n…and {len(blocking) - MAX_ROWS} more in the job summary.")
    if new_ok:
        out += ["", "<details><summary>New but not blocking "
                f"({len(new_ok)}): accepted, or no fix available yet</summary>", "", head]
        out += [_row(f) + f" <sub>{_md(f['why_not_blocking'])}</sub>" for f in new_ok[:MAX_ROWS]]
        out.append("</details>")
    if existing:
        by_area: dict[str, int] = {}
        for f in existing:
            by_area[f["control"]] = by_area.get(f["control"], 0) + 1
        parts = ", ".join(f"{n} {a}" for a, n in by_area.items())
        out += ["", f"<details><summary>Already on the base branch ({len(existing)}: {parts}), "
                "not blocking</summary>", "", head]
        out += [_row(f) for f in existing[:MAX_ROWS]]
        out.append("</details>")

    expired = [e for d in docs for e in d.get("expired_exceptions", [])]
    if expired:
        out += ["", "### ⏰ Expired exceptions in catalog.yaml",
                "These risk acceptances have expired, so their findings count again. Renew or fix:"]
        out += [f"- `{_md(e.get('control'))}` {_md(e.get('rule') or e.get('package') or '')}: "
                f"{_md(e.get('reason'))} (owner {_md(e.get('owner'))}, expired {_md(e.get('expires'))})"
                for e in expired]

    out += ["", "<sub>Not a real issue? Add a time-boxed exception to "
            "[`catalog.yaml`](https://github.com/Hel-Isa-Labs/appsec-guardrails/blob/main/catalog.yaml) "
            "(repo, control, rule, reason, owner, expires) instead of re-reviewing it on every PR. "
            "Triage labels are advisory and never change the result."
            + (f" · [Run details]({run_url})" if run_url else "") + "</sub>"]
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--run-url")
    a = ap.parse_args()
    docs = [json.loads(p.read_text()) for p in sorted(Path(a.findings).glob("*.json"))]
    Path(a.out).write_text(build(docs, a.run_url))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
