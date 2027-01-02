"""Offline tests for gate/evaluate.py, gate/report.py and gate/triage.py.

Run: python -m unittest discover -s tests
"""
import datetime as dt
import json
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "gate"))

import evaluate  # noqa: E402
import report  # noqa: E402
import triage  # noqa: E402


def semgrep(path, line, rule="yaml.github-actions.security.mutable-tag.mutable-tag"):
    return {"check_id": rule, "path": path, "start": {"line": line}, "end": {"line": line},
            "extra": {"message": "Pin the action", "severity": "ERROR", "lines": "requires login"}}


def osv_doc(name, version, vid, fixed=None, sev="7.5"):
    events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
    return {"results": [{"source": {"path": "/src/requirements.txt"}, "packages": [{
        "package": {"name": name, "version": version, "ecosystem": "PyPI"},
        "vulnerabilities": [{"id": vid, "summary": "bad thing",
                             "affected": [{"package": {"name": name, "ecosystem": "PyPI"},
                                           "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}],
        "groups": [{"ids": [vid], "max_severity": sev}]}]}]}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def write(self, rel, text):
        p = self.tmp / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text))
        return p

    def run_eval(self, tool, head, base=None, catalog=None, extra=(), head_src=None, base_src=None):
        h = self.write(f"{tool}-head.json", json.dumps(head))
        args = [sys.executable, str(ROOT / "gate" / "evaluate.py"), "--tool", tool, "--head", str(h),
                "--repo", "demo", "--out", str(self.tmp / "out.json"), "--today", "2026-12-18"]
        if head_src:
            args += ["--head-src", str(head_src)]
        if base is not None:
            b = self.write(f"{tool}-base.json", json.dumps(base))
            args += ["--base", str(b)]
            if base_src:
                args += ["--base-src", str(base_src)]
        if catalog:
            args += ["--catalog", str(self.write("catalog.yaml", catalog))]
        rc = subprocess.run(args + list(extra), capture_output=True, text=True).returncode
        return rc, json.loads((self.tmp / "out.json").read_text())


class TestSemgrepDiff(Base):
    def test_existing_finding_does_not_block_even_if_line_moved(self):
        self.write("head/.github/workflows/ci.yml", "x: 1\nnew: line\n      - uses: actions/checkout@v4\n")
        self.write("base/.github/workflows/ci.yml", "x: 1\n      - uses: actions/checkout@v4\n")
        rc, out = self.run_eval("semgrep",
                                {"results": [semgrep(".github/workflows/ci.yml", 3)]},
                                {"results": [semgrep(".github/workflows/ci.yml", 2)]},
                                head_src=self.tmp / "head", base_src=self.tmp / "base")
        self.assertEqual(rc, 0)
        self.assertFalse(out["findings"][0]["new"])
        self.assertIn("already on base", out["findings"][0]["why_not_blocking"])

    def test_new_finding_blocks(self):
        self.write("head/a.yml", "      - uses: actions/checkout@v4\n      - uses: actions/setup-python@v5\n")
        self.write("base/a.yml", "      - uses: actions/checkout@v4\n")
        rc, out = self.run_eval("semgrep",
                                {"results": [semgrep("a.yml", 1), semgrep("a.yml", 2)]},
                                {"results": [semgrep("a.yml", 1)]},
                                head_src=self.tmp / "head", base_src=self.tmp / "base")
        self.assertEqual(rc, 1)
        self.assertEqual([f["blocking"] for f in out["findings"]], [False, True])

    def test_push_run_reports_only(self):
        self.write("a.yml", "      - uses: actions/checkout@v4\n")
        rc, out = self.run_eval("semgrep", {"results": [semgrep("a.yml", 1)]}, head_src=self.tmp)
        self.assertEqual(rc, 0)
        self.assertFalse(out["compared_to_base"])
        rc, _ = self.run_eval("semgrep", {"results": [semgrep("a.yml", 1)]}, head_src=self.tmp,
                              extra=["--block-without-base"])
        self.assertEqual(rc, 1)


class TestOsv(Base):
    def test_new_fixable_blocks_and_unfixable_does_not(self):
        rc, out = self.run_eval("osv", osv_doc("pillow", "9.5.0", "GHSA-aaaa", fixed="10.0.1"), {"results": []})
        self.assertEqual(rc, 1)
        self.assertEqual(out["findings"][0]["fix"], "upgrade pillow to 10.0.1")
        self.assertEqual(out["findings"][0]["severity"], "high")
        rc, out = self.run_eval("osv", osv_doc("pillow", "9.5.0", "GHSA-aaaa"), {"results": []})
        self.assertEqual(rc, 0)
        self.assertIn("no fixed version", out["findings"][0]["why_not_blocking"])

    def test_block_unfixed_blocks_only_new_ones(self):
        doc = osv_doc("foo", "1.0", "GHSA-x")
        rc, _ = self.run_eval("osv", doc, base={"results": []}, extra=["--block-unfixed"])
        self.assertEqual(rc, 1)
        rc, _ = self.run_eval("osv", doc, base=doc, extra=["--block-unfixed"])
        self.assertEqual(rc, 0)

    def test_version_bump_to_still_vulnerable_is_not_new(self):
        rc, out = self.run_eval("osv", osv_doc("idna", "3.9.0", "GHSA-b", fixed="3.22"),
                                osv_doc("idna", "3.7.0", "GHSA-b", fixed="3.22"))
        self.assertEqual(rc, 0)
        self.assertFalse(out["findings"][0]["new"])

    def test_fix_version_picks_lowest_newer(self):
        doc = osv_doc("x", "2.0.0", "GHSA-c", fixed="1.5.0")
        doc["results"][0]["packages"][0]["vulnerabilities"][0]["affected"][0]["ranges"].append(
            {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.10"}]})
        doc["results"][0]["packages"][0]["vulnerabilities"][0]["affected"][0]["ranges"].append(
            {"type": "ECOSYSTEM", "events": [{"introduced": "2.0.0"}, {"fixed": "2.0.9"}]})
        _, out = self.run_eval("osv", doc, {"results": []})
        self.assertEqual(out["findings"][0]["fix"], "upgrade x to 2.0.9")


class TestExceptions(Base):
    CATALOG = """
    exceptions:
      - repo: demo
        control: iac
        rule: DS-0002
        reason: base image needs root for apt
        owner: hel-isa
        expires: 2027-01-31
      - repo: demo
        control: sast
        rule: "*mutable-tag"
        reason: old
        owner: hel-isa
        expires: 2026-01-01
    """

    def trivy(self, rid="DS-0002"):
        return {"Results": [{"Target": "Dockerfile", "Misconfigurations": [
            {"ID": rid, "Title": "root user", "Severity": "HIGH", "Status": "FAIL", "Message": "m"}]}]}

    def test_active_exception_suppresses(self):
        rc, out = self.run_eval("trivy", self.trivy(), {"Results": []}, catalog=self.CATALOG)
        self.assertEqual(rc, 0)
        self.assertEqual(out["findings"][0]["suppressed"]["owner"], "hel-isa")

    def test_other_rule_not_suppressed(self):
        rc, _ = self.run_eval("trivy", self.trivy("DS-0026"), {"Results": []}, catalog=self.CATALOG)
        self.assertEqual(rc, 1)

    def test_expired_exception_is_ignored_and_reported(self):
        self.write("a.yml", "uses: x@v1\n")
        rc, out = self.run_eval("semgrep", {"results": [semgrep("a.yml", 1)]}, {"results": []},
                                catalog=self.CATALOG, head_src=self.tmp)
        self.assertEqual(rc, 1)
        self.assertEqual(len(out["expired_exceptions"]), 1)


class TestReport(Base):
    def test_comment_has_marker_and_sections(self):
        docs = [{"tool": "osv", "control": "dependencies", "compared_to_base": True, "expired_exceptions": [],
                 "findings": [
                     {"tool": "osv", "control": "dependencies", "short": "GHSA-1", "title": "pillow 9.5.0: bad",
                      "path": "requirements.txt", "line": None, "severity": "high", "fix": "upgrade pillow to 10",
                      "new": True, "blocking": True, "why_not_blocking": "",
                      "triage": {"label": "not imported", "detail": "transitive"}},
                     {"tool": "osv", "control": "dependencies", "short": "GHSA-2", "title": "old | thing",
                      "path": "requirements.txt", "line": None, "severity": "low", "new": False,
                      "blocking": False, "why_not_blocking": "already on base branch"}]}]
        md = report.build(docs, "https://example/run")
        self.assertTrue(md.startswith(report.MARKER))
        self.assertIn("1 new finding(s) to fix", md)
        self.assertIn("Already on the base branch (1", md)
        self.assertIn("old \\| thing", md)  # pipes escaped for the table


class TestTriage(Base):
    def test_reachability_uses_import_names(self):
        repo = self.tmp / "r"
        self.write("r/app.py", "from PIL import Image\nimport requests\n")
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        hit = triage.reachability({"ecosystem": "PyPI", "package": "Pillow"}, str(repo))
        self.assertEqual(hit["label"], "imported")
        miss = triage.reachability({"ecosystem": "PyPI", "package": "idna"}, str(repo))
        self.assertEqual(miss["label"], "not imported")

    def test_llm_unavailable_is_not_triaged(self):
        note = triage.llm_note({"tool": "semgrep", "rule": "r", "title": "t", "path": "nope.py", "line": 1},
                               str(self.tmp), "http://127.0.0.1:9", "m")
        self.assertEqual(note["label"], "not triaged")


if __name__ == "__main__":
    unittest.main()
