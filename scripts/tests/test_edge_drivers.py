"""CI must run every edge loopback driver, and must not publish without them."""

from collections import Counter
import importlib.util
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "run_edge_drivers", ROOT / "scripts" / "run_edge_drivers.py"
)
drivers = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(drivers)


def _jobs(workflow):
    body = workflow.split("\njobs:\n", 1)[1]
    parts = re.split(r"^  ([\w-]+):\n", body, flags=re.MULTILINE)
    return dict(zip(parts[1::2], parts[2::2]))


class EdgeDriverManifestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.jobs = _jobs((ROOT / ".github/workflows/ci.yml").read_text())
        cls.invocations = [
            (script, tuple(sorted(env.items())))
            for group in drivers.GROUPS.values()
            for script, env in group
        ]

    def test_every_driver_script_is_in_exactly_the_manifest(self):
        on_disk = {path.name for path in (ROOT / "scripts").glob("run-*.py")}
        self.assertTrue(on_disk)
        self.assertEqual({script for script, _ in self.invocations}, on_disk)

    def test_no_invocation_runs_twice(self):
        repeated = [item for item, n in Counter(self.invocations).items() if n > 1]
        self.assertEqual(repeated, [])

    def test_every_purge_backend_contract_is_selected(self):
        ignored = re.compile(
            r'#\[ignore = "[^"]*\bpurge backend"\]\s*(?:#\[[^\]]*\]\s*)*(?:async )?fn (\w+)'
        )
        contracts = [
            name
            for path in (ROOT / "src").rglob("*.rs")
            for name in ignored.findall(path.read_text())
        ]
        selected = [
            dict(env)["TEST_CDN_CONTRACT"]
            for _, env in self.invocations
            if "TEST_CDN_CONTRACT" in dict(env)
        ]
        self.assertTrue(contracts)
        self.assertEqual(sorted(selected), sorted(contracts))

    def test_every_invalidation_setting_is_used(self):
        source = (ROOT / "scripts" / drivers.INVALIDATION).read_text()
        for name in set(re.findall(r'environ(?:\.get)?[\(\[]"(TEST_CDN_\w+)"', source)):
            with self.subTest(variable=name):
                self.assertTrue(
                    any(name in dict(env) for _, env in self.invocations),
                    f"no invocation sets {name}",
                )

    def test_ci_runs_every_group(self):
        job = self.jobs["edge-drivers"]
        # Nothing but the group list, so no `exclude` can drop one.
        groups = re.search(r"^      matrix:\n        group: \[(.+)\]\n    steps:$", job, re.MULTILINE)
        self.assertIsNotNone(groups)
        self.assertEqual(sorted(groups.group(1).split(", ")), sorted(drivers.GROUPS))
        self.assertRegex(
            job,
            r"(?m)^        run: python3 scripts/run_edge_drivers\.py --group \$\{\{ matrix\.group \}\}$",
        )
        self.assertNotIn("continue-on-error", job)
        self.assertNotRegex(job, r"(?m)^\s+(?:- )?if:")

    def test_unit_tests_still_run_in_ci_and_everything_runs_locally(self):
        self.assertRegex(
            self.jobs["test"], r"(?m)^        run: \./scripts/run-edge-tests\.sh --unit-only$"
        )
        script = (ROOT / "scripts/run-edge-tests.sh").read_text()
        self.assertRegex(script, r"(?m)^VICEROY=\S+ python3 scripts/run_edge_drivers\.py$")

    def test_everything_after_the_tests_waits_for_the_drivers(self):
        waiting = {name for name in self.jobs if name not in ("test", "edge-drivers")}
        self.assertIn("deploy", waiting)
        for name in waiting:
            with self.subTest(job=name):
                self.assertIn("    needs: [test, edge-drivers]\n", self.jobs[name])
                # These run a job even when something it needs has failed.
                self.assertNotRegex(self.jobs[name], r"always\(\)|failure\(\)|cancelled\(\)")


if __name__ == "__main__":
    unittest.main()
