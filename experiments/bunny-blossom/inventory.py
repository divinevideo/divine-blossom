"""Record the Fastly route matchers without pretending the spike implements them."""
import hashlib
import json
import re
from pathlib import Path
from typing import Any

# Top-level `match ...` or `if ...` dispatch statements inside `route_request`
# before the main `match (method, path.as_str())` block (4-space Rust indent).
PRE_MATCH_RE = re.compile(r"^    (?:match\s+|if\s+)")


def extract_inventory(source: str) -> dict[str, Any]:
    """Parse pre-match dispatches and canonical tuple matchers from src/main.rs."""
    start = source.index("fn route_request(")
    match_start = source.index("match (", start)
    pre_match: list[dict[str, Any]] = []
    prefix_lines = source[start:match_start].splitlines()
    prefix_offset = source[:start].count("\n") + 1
    for number, line in enumerate(prefix_lines, prefix_offset):
        if PRE_MATCH_RE.match(line):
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
