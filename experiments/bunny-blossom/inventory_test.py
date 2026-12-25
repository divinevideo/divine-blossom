"""Ensure the Fastly route inventory and cutover parity table stay in sync with src/main.rs."""
import json
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

import inventory


class InventoryTests(unittest.TestCase):
    def test_pre_match_dispatches_are_explicit(self):
        recorded = json.loads((HERE / "routes.json").read_text())
        dispatches = recorded.get("pre_match_dispatches", [])
        self.assertEqual(len(dispatches), 3)
        text = " ".join(row["matcher"] for row in dispatches)
        for dispatch in ("b2_cdn::route", "canary::route", "/api/bunny-playback/"):
            self.assertIn(dispatch, text)

    def test_routes_json_matches_src_main_rs_matchers(self):
        recorded = json.loads((HERE / "routes.json").read_text())
        src_main = (HERE.parents[1] / "src/main.rs").read_text()
        extracted = inventory.extract_inventory(src_main)

        self.assertEqual(recorded.get("source"), extracted["source"])
        self.assertEqual(
            [row["matcher"] for row in recorded.get("pre_match_dispatches", [])],
            [row["matcher"] for row in extracted["pre_match_dispatches"]],
            "routes.json pre_match_dispatches drifted from src/main.rs; run python3 inventory.py",
        )
        self.assertEqual(
            [row["matcher"] for row in recorded.get("routes", [])],
            [row["matcher"] for row in extracted["routes"]],
            "routes.json canonical routes drifted from src/main.rs; run python3 inventory.py",
        )

    def test_extract_inventory_captures_unlisted_pre_match_dispatch(self):
        sample = """
fn route_request(req: Request) -> Result<Response> {
    match b2_cdn::route(&req) {
        _ => {}
    }
    if path.starts_with("/new-pre-match/") {
        return handle_new(req);
    }
    match (method, path.as_str()) {
        (Method::GET, "/") => Ok(handle_landing_page()),
    }
}

fn next_fn() {}
"""
        extracted = inventory.extract_inventory(sample)
        self.assertEqual(
            [row["matcher"] for row in extracted["pre_match_dispatches"]],
            [
                "match b2_cdn::route(&req) {",
                'if path.starts_with("/new-pre-match/") {',
            ],
        )
        self.assertEqual(
            [row["matcher"] for row in extracted["routes"]],
            ['(Method::GET, "/")'],
        )

    def test_every_fastly_route_has_cutover_parity_entry(self):
        recorded = json.loads((HERE / "routes.json").read_text())
        parity_doc = (HERE / "CUTOVER_PARITY.md").read_text()

        def md_escape(matcher: str) -> str:
            return matcher.replace("|", "\\|")

        for section in ("pre_match_dispatches", "routes"):
            for row in recorded.get(section, []):
                matcher = row["matcher"]
                expected = f"`{md_escape(matcher)}`"
                self.assertIn(
                    expected,
                    parity_doc,
                    f"Missing CUTOVER_PARITY.md entry for {section} matcher: {matcher}",
                )


if __name__ == "__main__":
    unittest.main()
