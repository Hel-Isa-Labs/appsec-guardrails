"""Offline tests for the v2 parts of scripts/sync.py (pinning, caller rendering)."""
import sys
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

import sync  # noqa: E402

SHA = "a" * 40


class FakeGH:
    def __init__(self, known):
        self.known, self.calls = known, []

    def get(self, path):
        self.calls.append(path)
        for k, v in self.known.items():
            if path == f"/repos/{k}":
                return 200, {"sha": v}
        return 404, {}


class TestPin(unittest.TestCase):
    def test_pins_steps_and_reusable_workflows_once_per_ref(self):
        gh = FakeGH({"actions/checkout/commits/v4": SHA, "org/shared/commits/v1": "b" * 40})
        text = (
            "jobs:\n"
            "  a:\n"
            "    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - uses: 'actions/checkout@v4'   # keep me\n"
            f"      - uses: actions/setup-python@{'c' * 40} # v5\n"
            "      - uses: ./local-action\n"
            "      - uses: docker://alpine:3\n"
            "  b:\n"
            "    uses: org/shared/.github/workflows/x.yml@v1\n"
            "  c:\n"
            "    uses: Hel-Isa-Labs/appsec-guardrails/.github/workflows/gate.yml@v2\n"
        )
        cache = {}
        out, bad = sync.pin_workflow(text, gh, cache)
        self.assertEqual(bad, [])
        self.assertIn(f"      - uses: actions/checkout@{SHA} # v4\n", out)
        self.assertIn(f"      - uses: 'actions/checkout@{SHA}' # v4 # keep me\n", out)
        self.assertIn(f"    uses: org/shared/.github/workflows/x.yml@{'b' * 40} # v1\n", out)
        self.assertIn("@v2\n", out)                      # platform caller left to render_caller
        self.assertIn("./local-action", out)
        self.assertEqual(sum("checkout" in c for c in gh.calls), 1)  # cached
        yaml.safe_load(out)                              # still valid YAML

    def test_unresolvable_ref_left_alone_and_reported(self):
        out, bad = sync.pin_workflow("    - uses: nope/nope@v9\n", FakeGH({}), {})
        self.assertEqual(out, "    - uses: nope/nope@v9\n")
        self.assertEqual(bad, ["nope/nope@v9"])

    def test_idempotent(self):
        gh = FakeGH({"actions/checkout/commits/v4": SHA})
        once, _ = sync.pin_workflow("      - uses: actions/checkout@v4\n", gh, {})
        twice, _ = sync.pin_workflow(once, gh, {})
        self.assertEqual(once, twice)


class TestCaller(unittest.TestCase):
    def test_render_pins_gate_and_scripts_to_same_sha(self):
        out = sync.render_caller(SHA).decode()
        self.assertIn(f"gate.yml@{SHA} # {sync.GATE_TAG}\n", out)
        self.assertIn(f"platform-ref: {SHA} # {sync.GATE_TAG}\n", out)
        doc = yaml.safe_load(out)
        self.assertEqual(doc["jobs"]["appsec-gate"]["with"]["platform-ref"], SHA)
        self.assertIn("pull-requests", doc["jobs"]["appsec-gate"]["permissions"])

    def test_render_without_sha_keeps_tag(self):
        self.assertEqual(sync.render_caller(None), sync.CALLER_SRC.read_bytes())


if __name__ == "__main__":
    unittest.main()
