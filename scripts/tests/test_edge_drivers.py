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

    def test_every_invalidation_contract_is_selected(self):
        source = (ROOT / "scripts" / drivers.INVALIDATION).read_text()
        for name in set(re.findall(r'environ(?:\.get)?[\(\[]"(TEST_CDN_\w+)"', source)):
            with self.subTest(variable=name):
                self.assertTrue(
                    any(name in dict(env) for _, env in self.invocations),
                    f"no invocation sets {name}",
                )

    def test_ci_runs_every_group(self):
        job = self.jobs["edge-drivers"]
        groups = re.search(r"^        group: \[(.+)\]$", job, re.MULTILINE).group(1)
        self.assertEqual(sorted(groups.split(", ")), sorted(drivers.GROUPS))
        self.assertIn("run_edge_drivers.py --group ${{ matrix.group }}", job)
        self.assertNotIn("continue-on-error", job)
        self.assertNotRegex(job, r"(?m)^    if:")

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
