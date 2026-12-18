#!/usr/bin/env python3
"""Advisory triage of gate findings, after appsec-contextual-triage.

Same two layers as hel-isa/appsec-contextual-triage:
  1. Deterministic reachability (always on): for dependency findings, is the
     vulnerable package imported anywhere in this repo's source? A package
     that is only pulled in transitively is much less likely to be exploitable.
  2. Local LLM audit note (opt-in, `ai-triage: true`): a model running on the
     runner itself (Ollama) reads the code around each SAST/IaC finding and
     says "likely real", "likely false positive" or "unsure", with one reason.
     Code never leaves the runner.

Fail-safe by design: triage only ADDS a label to the PR comment. It never
changes whether the gate passes, and if the model is unavailable the finding
is shown as "not triaged".

Usage: triage.py --findings DIR --src . [--ollama http://127.0.0.1:11434 --model llama3.2:3b]
Rewrites each DIR/*.json in place, adding a "triage" object to findings.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

MAX_LLM = 15          # findings sent to the model per run (CI time budget)
CONTEXT_LINES = 12    # lines of code around a finding given to the model

# Distribution name -> import name, where they differ.
IMPORT_NAMES = {
    "pillow": ["PIL"], "pyyaml": ["yaml"], "beautifulsoup4": ["bs4"],
    "scikit-learn": ["sklearn"], "python-multipart": ["multipart", "python_multipart"],
    "python-dotenv": ["dotenv"], "opencv-python": ["cv2"], "pymupdf": ["fitz"],
    "python-jose": ["jose"], "pyjwt": ["jwt"], "protobuf": ["google.protobuf"],
    "msgpack-python": ["msgpack"], "attrs": ["attr", "attrs"],
}
SRC_GLOBS = {
    "PyPI": ["*.py"],
    "npm": ["*.js", "*.jsx", "*.ts", "*.tsx", "*.mjs", "*.cjs"],
    "Go": ["*.go"],
}


def _git_grep(pattern: str, globs: list[str], src: str) -> list[str]:
    cmd = ["git", "-C", src, "grep", "-l", "-E", pattern, "--"] + globs
    r = subprocess.run(cmd, capture_output=True, text=True, check=False)
    return [line for line in r.stdout.splitlines() if line]


def reachability(f: dict, src: str) -> dict:
    eco, name = f.get("ecosystem", ""), f.get("package", "")
    globs = SRC_GLOBS.get(eco)
    if not globs or not name:
        return {"label": "not checked", "detail": f"no import check for {eco or 'this ecosystem'}"}
    if eco == "PyPI":
        mods = IMPORT_NAMES.get(name.lower(), [re.sub(r"[-.]", "_", name)])
        alt = "|".join(re.escape(m) for m in mods)
        pattern = rf"^\s*(import|from)\s+({alt})(\.|\s|,|$)"
    elif eco == "npm":
        n = re.escape(name)
        pattern = rf"(require\(\s*['\"]{n}(/[^'\"]*)?['\"]|from\s+['\"]{n}(/[^'\"]*)?['\"]|import\s+['\"]{n})"
    else:
        pattern = re.escape(name)
    files = _git_grep(pattern, globs, src)
    if files:
        shown = ", ".join(files[:3]) + (f" +{len(files) - 3} more" if len(files) > 3 else "")
        return {"label": "imported", "detail": f"imported directly in {shown}"}
    return {"label": "not imported", "detail": "not imported directly (transitive or unused); lower risk"}


def _snippet(src: str, path: str, line: int | None) -> str:
    p = Path(src, path)
    try:
        text = p.read_text(errors="replace").splitlines()
    except OSError:
        return ""
    if not line:
        return "\n".join(text[: CONTEXT_LINES * 2])
    lo, hi = max(0, line - 1 - CONTEXT_LINES), min(len(text), line + CONTEXT_LINES)
    return "\n".join(f"{i + 1}: {t}" for i, t in enumerate(text[lo:hi], start=lo))


def _ask(ollama: str, model: str, prompt: str) -> dict:
    payload = json.dumps({"model": model, "prompt": prompt, "stream": False, "format": "json",
                          "options": {"num_predict": 200, "temperature": 0}})
    # curl keeps this script dependency-free; the URL is a fixed local endpoint.
    r = subprocess.run(["curl", "-fsS", "--max-time", "60", f"{ollama}/api/generate",
                        "-H", "Content-Type: application/json", "-d", payload],
                       capture_output=True, text=True, check=False)
    if r.returncode != 0:
        return {}
    try:
        return json.loads(json.loads(r.stdout).get("response") or "{}")
    except (json.JSONDecodeError, AttributeError):
        return {}


def llm_note(f: dict, src: str, ollama: str, model: str) -> dict:
    code = _snippet(src, f.get("path") or "", f.get("line"))
    prompt = (
        "You are an application security reviewer. A scanner reported this finding.\n"
        f"Scanner: {f['tool']}\nRule: {f['rule']}\nMessage: {f['title']}\n"
        f"File: {f.get('path')} line {f.get('line')}\n\nCode:\n{code}\n\n"
        "Is this a real, exploitable issue in this code? Answer only JSON: "
        '{"verdict": "likely real" | "likely false positive" | "unsure", '
        '"reason": "<one sentence, max 25 words>"}'
    )
    ans = _ask(ollama, model, prompt)
    verdict = str(ans.get("verdict", "")).lower().strip()
    if verdict not in ("likely real", "likely false positive", "unsure"):
        return {"label": "not triaged", "detail": "model unavailable or gave no valid answer"}
    return {"label": verdict, "detail": str(ans.get("reason", ""))[:200], "by": model}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--findings", required=True)
    ap.add_argument("--src", default=".")
    ap.add_argument("--ollama")
    ap.add_argument("--model", default="llama3.2:3b")
    a = ap.parse_args()

    budget = MAX_LLM
    for fp in sorted(Path(a.findings).glob("*.json")):
        doc = json.loads(fp.read_text())
        for f in doc.get("findings", []):
            if not (f.get("blocking") or f.get("new")):
                continue  # only spend effort on what the PR author must look at
            if f["tool"] == "osv":
                f["triage"] = reachability(f, a.src)
            elif a.ollama and f["tool"] in ("semgrep", "trivy") and budget > 0:
                budget -= 1
                f["triage"] = llm_note(f, a.src, a.ollama, a.model)
        fp.write_text(json.dumps(doc, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
