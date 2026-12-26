import copy
import re
import unittest

from block_media_bots import (
    BLOCKED_TOKENS,
    MAX_RULES_PER_ZONE,
    PATTERNS_PER_TRIGGER,
    RULE_PREFIX,
    TRIGGERS_PER_RULE,
    apply,
    compare,
    desired_rules,
)
from deploy_bunny_blossom import audit_pull_zone, configure_blossom_pull_zone


def refused(user_agent: str) -> bool:
    """Evaluate the rules' Lua patterns, which use only constructs shared with re."""
    for rule in desired_rules():
        for trigger in rule["Triggers"]:
            for pattern in trigger["PatternMatches"]:
                lua = pattern.removeprefix("pattern:")
                if re.search(lua.replace("%w", "A-Za-z0-9").replace("%-", r"\-"), user_agent):
                    return True
    return False


class FakeBunny:
    """Stores Edge Rules the way the API does, and records every write."""

    def __init__(self, rules=()):
        self.rules = [copy.deepcopy(rule) for rule in rules]
        self.writes = []

    def req(self, method, path, body=None):
        if method == "GET":
            return {"Id": 42, "EdgeRules": copy.deepcopy(self.rules)}
        self.writes.append((method, path))
        if method == "DELETE":
            self.rules = [r for r in self.rules if r["Guid"] != path.rsplit("/", 1)[1]]
        elif path.endswith("/edgerules/addOrUpdate"):
            rule = {**copy.deepcopy(body), "Guid": body.get("Guid") or f"new-{len(self.writes)}"}
            self.rules = [r for r in self.rules if r["Guid"] != rule["Guid"]] + [rule]
        return None


def live(rule, guid):
    return {**copy.deepcopy(rule), "Guid": guid}


class RefusedAgentsTest(unittest.TestCase):
    def test_every_listed_bot_is_refused_in_any_letter_case(self):
        for token in BLOCKED_TOKENS:
            for spelling in (token, token.upper(), token.title()):
                with self.subTest(spelling=spelling):
                    self.assertTrue(refused(f"{spelling}/1.0"))
                    self.assertTrue(refused(f"Mozilla/5.0 (compatible; {spelling}/1.0; +https://example.com)"))

    def test_the_bots_that_must_not_be_dropped(self):
        for user_agent in [
            "GPTBot/1.3", "OAI-SearchBot/1.3", "ChatGPT-User/1.0", "ClaudeBot/1.0", "Claude-User/1.0",
            "Claude-SearchBot/1.0", "PerplexityBot/1.0", "Perplexity-User/1.0", "CCBot/2.0", "Bytespider",
            "Amazonbot/0.1", "meta-externalagent/1.1", "GoogleOther-Video/1.0", "Applebot-Extended/0.1",
            "AI2Bot-Dolma/1.0", "Reflectionbot/1.0", "AhrefsBot/7.0", "SemrushBot/7", "Scrapy/2.11",
        ]:
            with self.subTest(user_agent=user_agent):
                self.assertTrue(refused(user_agent))

    def test_viewers_search_engines_and_link_previews_are_served(self):
        for user_agent in [
            "",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/143.0 Safari/537.36",
            "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1",
            "Dart/3.9 (dart:io)",
            "AppleCoreMedia/1.0.0.23A341 (iPhone; U; CPU OS 19_0 like Mac OS X; en_us)",
            "ExoPlayerLib/2.19.1",
            "okhttp/4.12.0",
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Googlebot-Video/1.0",
            "Googlebot-Image/1.0",
            "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)",
            "Mozilla/5.0 (Macintosh) Version/17.4 Safari/605.1.15 (Applebot/0.1; +http://www.apple.com/go/applebot)",
            "facebookexternalhit/1.1 (+http://www.facebook.com/externalhit_uatext.php)",
            "Twitterbot/1.0",
            "Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)",
            "Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)",
            "WhatsApp/2.23.20.0",
            "TelegramBot (like TwitterBot)",
            "ShowyouBot (http://showyou.com/crawler)",
        ]:
            with self.subTest(user_agent=user_agent):
                self.assertFalse(refused(user_agent))


class RuleShapeTest(unittest.TestCase):
    def test_rules_block_on_user_agent_alone_within_bunny_limits(self):
        for rule in desired_rules():
            self.assertTrue(rule["Enabled"])
            self.assertEqual(rule["ActionType"], 4)
            self.assertEqual(rule["TriggerMatchingType"], 0)
            self.assertLessEqual(len(rule["Triggers"]), TRIGGERS_PER_RULE)
            for trigger in rule["Triggers"]:
                self.assertEqual((trigger["Type"], trigger["Parameter1"]), (1, "User-Agent"))
                self.assertEqual(trigger["PatternMatchingType"], 0)
                self.assertLessEqual(len(trigger["PatternMatches"]), PATTERNS_PER_TRIGGER)

    def test_the_cutover_tooling_accepts_and_keeps_these_rules(self):
        client = FakeBunny(live(rule, f"bots-{i}") for i, rule in enumerate(desired_rules()))
        configure_blossom_pull_zone(client, 42)
        self.assertTrue(compare({"EdgeRules": client.rules})["ok"])
        self.assertEqual(audit_pull_zone(client, 42)["conflicting_unmanaged_rules"], [])


class ApplyTest(unittest.TestCase):
    other = {"Guid": "theirs", "Description": "someone else's rule", "ActionType": 3, "Enabled": True}

    def test_adds_the_rules_and_touches_nothing_else(self):
        client = FakeBunny([self.other])
        self.assertFalse(compare({"EdgeRules": client.rules})["ok"])

        self.assertTrue(apply(client, 42)["ok"])

        self.assertIn(self.other, client.rules)
        self.assertEqual({path for _, path in client.writes}, {"/pullzone/42/edgerules/addOrUpdate"})

    def test_a_second_run_writes_nothing(self):
        client = FakeBunny()
        apply(client, 42)
        client.writes.clear()
        apply(client, 42)
        self.assertEqual(client.writes, [])

    def test_repairs_a_disabled_rule_and_removes_leftovers(self):
        rules = [live(rule, f"bots-{i}") for i, rule in enumerate(desired_rules())]
        rules[0]["Enabled"] = False
        stale = {**rules[1], "Guid": "stale", "Description": f"{RULE_PREFIX} an older rule"}
        client = FakeBunny([*rules, stale, self.other])

        self.assertTrue(apply(client, 42)["ok"])

        self.assertEqual({r["Guid"] for r in client.rules}, {*(r["Guid"] for r in rules), "theirs"})

    def test_refuses_to_pass_the_zone_rule_limit(self):
        client = FakeBunny({**self.other, "Guid": f"g{i}"} for i in range(MAX_RULES_PER_ZONE))
        with self.assertRaisesRegex(RuntimeError, "limit"):
            apply(client, 42)
        self.assertEqual(client.writes, [])


if __name__ == "__main__":
    unittest.main()
