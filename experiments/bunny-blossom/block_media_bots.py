#!/usr/bin/env python3
"""Refuse Divine's media files to AI crawlers, AI assistants and scrapers at Bunny.

Compares the managed Edge Rules with a live Pull Zone, and with --apply writes
them. It touches only rules whose description starts with RULE_PREFIX: no zone
settings, no other rules, no purge.

The rules use Bunny's Block Request action, which runs before the cache lookup,
so a cached file is refused too and a refusal is never stored for a viewer:
https://bunny.net/docs/cdn/edge-rules/ordering.md

Google, Bing, Apple and link-preview bots keep the files, because video results
and share cards need them. A bot that sends a browser User-Agent is not stopped.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from deploy_bunny_blossom import BunnyClient, _rule_matches, load_api_key

RULE_PREFIX = "media-bots:"
MEDIA_HOSTNAME = "media.divine.video"
# https://bunny.net/docs/cdn/limits.md
PATTERNS_PER_TRIGGER = 5
TRIGGERS_PER_RULE = 5
MAX_RULES_PER_ZONE = 50

# The first two groups mirror divine-router, which refuses the same bots on
# Divine's web and API hosts (SCRAPER_BYPASS_UA_TOKENS in bunny/deploy_bunny.py).
SCRAPER_TOKENS = (
    "gptbot", "claudebot", "anthropic-ai", "bytespider", "amazonbot",
    "meta-externalagent", "facebookbot", "googleother", "ccbot", "petalbot",
    "semrushbot", "ahrefsbot", "mj12bot", "dotbot", "dataforseobot", "blexbot",
    "diffbot", "applebot-extended", "scrapy", "imagesiftbot", "youbot",
    "cohere-ai", "cohere-training-data-crawler", "ai2bot", "timpibot",
    "omgilibot", "webzio-extended", "deepseekbot", "pangubot", "reflectionbot",
)
ASSISTANT_TOKENS = (
    "chatgpt-user", "oai-searchbot", "claude-web", "claude-user",
    "claude-searchbot", "meta-externalfetcher", "perplexitybot",
)
# Documented AI agents and crawlers that divine-router does not list.
MEDIA_ONLY_TOKENS = (
    "perplexity-user", "meta-webindexer", "google-cloudvertexbot",
    "mistralai-user", "duckassistbot", "exasearchbot", "exauser",
    "elevenlabscrawler",
)
BLOCKED_TOKENS = SCRAPER_TOKENS + ASSISTANT_TOKENS + MEDIA_ONLY_TOKENS


def token_patterns(token: str) -> list[str]:
    """Bunny Edge Rule patterns that match a token in any letter case."""
    body = "".join(
        f"[{c}{c.upper()}]" if c.isalpha() else f"%{c}" if c == "-" else c
        for c in token
    )
    if token == "youbot":
        # ShowyouBot is a link-preview bot (lowercase "y"), so YouBot must not
        # match it. Bunny's Edge Rule API requires anchored patterns (^...$),
        # rejects negated character sets ([^%w]), and does not anchor a bare
        # leading ^ on header pattern: rules at runtime, so match literal
        # "YouBot*" (exact case, allowing ShowyouBot) plus any case after a
        # non-alphanumeric delimiter (%W).
        return ["YouBot*", f"pattern:^.*%W{body}.*$"]
    return [f"pattern:^.*{body}.*$"]


def desired_rules() -> list[dict[str, Any]]:
    patterns = [pattern for token in BLOCKED_TOKENS for pattern in token_patterns(token)]
    triggers = [
        {
            "Type": 1,  # RequestHeader
            "PatternMatchingType": 0,  # MatchAny
            "Parameter1": "User-Agent",
            "PatternMatches": patterns[i : i + PATTERNS_PER_TRIGGER],
        }
        for i in range(0, len(patterns), PATTERNS_PER_TRIGGER)
    ]
    return [
        {
            "Description": f"{RULE_PREFIX} refuse AI crawlers and scrapers (part {part})",
            "Enabled": True,
            "ActionType": 4,  # BlockRequest
            "ActionParameter1": "",
            "ActionParameter2": "",
            "ActionParameter3": "",
            "ExtraActions": [],
            "TriggerMatchingType": 0,  # MatchAny
            "Triggers": triggers[i : i + TRIGGERS_PER_RULE],
        }
        for part, i in enumerate(range(0, len(triggers), TRIGGERS_PER_RULE), start=1)
    ]


def compare(zone: dict[str, Any]) -> dict[str, Any]:
    """Say which managed rules are missing, changed or left over on a live zone."""
    managed: dict[str, list[dict[str, Any]]] = {}
    for rule in zone.get("EdgeRules") or []:
        description = str(rule.get("Description") or "")
        if description.startswith(RULE_PREFIX):
            managed.setdefault(description, []).append(rule)

    desired = {rule["Description"]: rule for rule in desired_rules()}
    missing = [name for name in desired if name not in managed]
    drifted = [
        name for name, rule in desired.items()
        if name in managed and not _rule_matches(managed[name][0], rule)
    ]
    leftover = [
        str(rule["Guid"])
        for name, rules in managed.items()
        for rule in (rules[1:] if name in desired else rules)
    ]
    return {
        "ok": not (missing or drifted or leftover),
        "missing": missing,
        "drifted": drifted,
        "leftover": leftover,
    }


def read_zone(client: BunnyClient, pull_zone_id: int, hostname: str) -> dict[str, Any]:
    """Fetch the zone, refusing one that does not serve the media host."""
    zone = client.req("GET", f"/pullzone/{pull_zone_id}")
    hostnames = [host.get("Value") for host in zone.get("Hostnames") or []]
    if hostname not in hostnames:
        raise RuntimeError(f"Pull Zone {pull_zone_id} does not serve {hostname}; it serves {hostnames}")
    return zone


def apply(client: BunnyClient, pull_zone_id: int, hostname: str = MEDIA_HOSTNAME) -> dict[str, Any]:
    zone = read_zone(client, pull_zone_id, hostname)
    before = compare(zone)
    live = zone.get("EdgeRules") or []
    if before["missing"] and len(live) + len(before["missing"]) > MAX_RULES_PER_ZONE:
        raise RuntimeError(
            f"Pull Zone {pull_zone_id} has {len(live)} Edge Rules; adding "
            f"{len(before['missing'])} would pass Bunny's limit of {MAX_RULES_PER_ZONE}"
        )

    guids: dict[str, str] = {}
    for rule in live:
        guids.setdefault(str(rule.get("Description") or ""), str(rule.get("Guid") or ""))
    for rule in desired_rules():
        name = rule["Description"]
        if name in before["missing"] or name in before["drifted"]:
            payload = {**rule, "Guid": guids[name]} if guids.get(name) else rule
            client.req("POST", f"/pullzone/{pull_zone_id}/edgerules/addOrUpdate", payload)

    # Confirm the wanted rules are live before deleting anything that may still be blocking.
    after = compare(read_zone(client, pull_zone_id, hostname))
    if after["missing"] or after["drifted"]:
        raise RuntimeError(f"Pull Zone {pull_zone_id} did not keep the rules: {json.dumps(after)}")
    for guid in after["leftover"]:
        client.req("DELETE", f"/pullzone/{pull_zone_id}/edgerules/{guid}")

    final = compare(read_zone(client, pull_zone_id, hostname))
    if not final["ok"]:
        raise RuntimeError(f"Pull Zone {pull_zone_id} did not keep the rules: {json.dumps(final)}")
    return final


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--pull-zone-id", type=int, required=True)
    parser.add_argument(
        "--hostname", default=MEDIA_HOSTNAME, help="Host the zone must serve (default: %(default)s)"
    )
    parser.add_argument("--apply", action="store_true", help="Write the rules (default: compare only)")
    args = parser.parse_args(argv)

    client = BunnyClient(load_api_key())
    if args.apply:
        report = apply(client, args.pull_zone_id, args.hostname)
    else:
        zone = read_zone(client, args.pull_zone_id, args.hostname)
        report = {"zone_rule_count": len(zone.get("EdgeRules") or []), **compare(zone)}
    print(json.dumps(report, indent=2))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
