"""Source contracts for refusing media files to AI crawlers and scrapers."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[2]
HASH = "ab" * 32


def media_bot_block() -> re.Match:
    recv = (ROOT / "vcl/recv.vcl").read_text()
    match = re.search(
        r"if \(fastly[.]ff[.]visits_this_service == 0 &&\s*"
        r'\(req[.]method == "GET" \|\| req[.]method == "HEAD"\) &&\s*'
        r'req[.]url ~ "(?P<path>[^"]+)" &&\s*'
        r'req[.]http[.]User-Agent ~ "(?P<agents>[^"]+)"\) \{\s*'
        r"error 640;\s*\}",
        recv,
    )
    assert match, "recv.vcl must refuse media to bots before any lookup or pass"
    return match


class MediaBotBlockContractTests(unittest.TestCase):
    def test_ai_crawlers_and_scrapers_are_refused(self):
        agents = re.compile(media_bot_block()["agents"])
        for user_agent in [
            "Mozilla/5.0 AppleWebKit/537.36 (compatible; GPTBot/1.3; +https://openai.com/gptbot)",
            "Mozilla/5.0 (compatible; OAI-SearchBot/1.3; +https://openai.com/searchbot)",
            "Mozilla/5.0 (compatible; ChatGPT-User/1.0; +https://openai.com/bot)",
            "Mozilla/5.0 (compatible; ClaudeBot/1.0; +claudebot@anthropic.com)",
            "Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)",
            "Mozilla/5.0 (compatible; PerplexityBot/1.0; +https://perplexity.ai/perplexitybot)",
            "Mozilla/5.0 (compatible; Perplexity-User/1.0; +https://perplexity.ai/perplexity-user)",
            "meta-externalagent/1.1 (+https://developers.facebook.com/docs/sharing/webmasters/crawler)",
            "CCBot/2.0 (https://commoncrawl.org/faq/)",
            "Mozilla/5.0 (Linux; Android 5.0) (compatible; Bytespider; spider-feedback@bytedance.com)",
            "GoogleOther-Video/1.0",
            "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)",
            "Scrapy/2.11 (+https://scrapy.org)",
        ]:
            with self.subTest(user_agent=user_agent):
                self.assertRegex(user_agent, agents)

    def test_viewers_search_engines_and_link_previews_keep_media(self):
        agents = re.compile(media_bot_block()["agents"])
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
        ]:
            with self.subTest(user_agent=user_agent):
                self.assertNotRegex(user_agent, agents)

    def test_every_media_path_is_covered(self):
        path = re.compile(media_bot_block()["path"])
        for url in [
            f"/{HASH}", f"/{HASH.upper()}", f"/{HASH}.mp4", f"/{HASH}.jpg", f"/{HASH}?x=1",
            f"/{HASH}.hls", f"/{HASH}/hls/master.m3u8", f"/{HASH}/hls/stream_720p.ts",
            f"/{HASH}/720p.mp4", f"/{HASH}.audio.m4a", f"/{HASH}.vtt",
        ]:
            with self.subTest(url=url):
                self.assertRegex(url, path)
        for url in ["/", "/upload", f"/list/{HASH}", "/health"]:
            with self.subTest(url=url):
                self.assertNotRegex(url, path)

    def test_the_refusal_precedes_every_early_exit(self):
        recv = (ROOT / "vcl/recv.vcl").read_text()
        self.assertLess(media_bot_block().start(), recv.index("return(pass);"))

    def test_the_refusal_is_a_403_that_nothing_stores(self):
        error = (ROOT / "vcl/error.vcl").read_text()
        block = error.split("if (obj.status == 640) {", 1)[1].split("return(deliver);", 1)[0]
        self.assertIn("set obj.status = 403;", block)
        self.assertIn('set obj.response = "Forbidden";', block)
        self.assertIn('set obj.http.Cache-Control = "private, no-store";', block)


if __name__ == "__main__":
    unittest.main()
