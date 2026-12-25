"""Record the Fastly route matchers without pretending the spike implements them."""
import hashlib
import json
import re
from pathlib import Path
from typing import Any

PRE_MATCH_MARKERS = (
    "match b2_cdn::route",
    "match canary::route",
    'path.strip_prefix("/api/bunny-playback/")',
)


def extract_inventory(source: str) -> dict[str, Any]:
    """Parse pre-match dispatches and canonical tuple matchers from src/main.rs."""
    start = source.index("fn route_request(")
    match_start = source.index("match (", start)
    pre_match: list[dict[str, Any]] = []
    prefix_lines = source[start:match_start].splitlines()
    prefix_offset = source[:start].count("\n") + 1
    for number, line in enumerate(prefix_lines, prefix_offset):
        if any(marker in line for marker in PRE_MATCH_MARKERS):
            pre_match.append({
                "source_line": number,
                "matcher": line.strip(),
                "parity": "not established",
            })
    end = source.index("\nfn ", match_start)
    lines = source[match_start:end].splitlines()
    offset = source[:match_start].count("\n") + 1
    routes: list[dict[str, Any]] = []
    pending: list[str] = []
    first = offset
    for number, line in enumerate(lines, offset):
        if re.match(r"\s*\((?:Method::|_)", line):
            pending = [line.strip()]
            first = number
        elif pending:
            pending.append(line.strip())
        if pending and "=>" in line:
            matcher = " ".join(pending).split("=>")[0].strip()
            routes.append({
                "source_line": first,
                "matcher": matcher,
                "parity": "not established",
            })
            pending = []

    return {
        "source": "src/main.rs:route_request",
        "source_sha256": hashlib.sha256(source.encode()).hexdigest(),
        "pre_match_dispatches": pre_match,
        "routes": routes,
    }


def main() -> int:
    root = Path(__file__).resolve().parents[2]
    source = (root / "src/main.rs").read_text()
    data = extract_inventory(source)
    (Path(__file__).parent / "routes.json").write_text(json.dumps(data, indent=2) + "\n")
    print(f"Recorded {len(data['routes'])} canonical route matchers; no parity claims inferred.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
