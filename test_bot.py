"""Check the Telegram page reader, the post text and the card page. Run: python3 test_bot.py"""
import bot
import card

PAGE = b'''
<div class="tgme_widget_message" data-post="infoseclive/7">
<div class="tgme_widget_message_text js-message_text" dir="auto"><i class="emoji"><b>\xf0\x9f\x9f\xa0</b></i> Acme VPN root RCE exploited<br/>Attackers at evil.com used it &amp; got root. A fix is out, e.g. in 1.3.<br/><br/>Score: 8/10 (exploited)<br/>Affected: Acme VPN 1.2 &lt;script&gt;<br/>Action: Upgrade to 1.3<br/><a href="https://example.org/a?b=1&amp;c=2">https://example.org/a?b=1&amp;c=2</a><br/><br/>Know someone? Share the channel: t.me/infoseclive</div>
<time datetime="2026-11-20T11:18:05+00:00">11:18</time></div>
<div class="tgme_widget_message" data-post="infoseclive/8">
<div class="tgme_widget_message_text js-message_text" dir="auto">The RSS feed is live.</div>
<time datetime="2026-11-20T12:00:00+00:00">12:00</time></div>
'''

alert, note = bot.parse_channel(PAGE)
assert alert.guid == "telegram:7" and alert.score == 8
assert alert.title == "Acme VPN root RCE exploited"
assert alert.summary == "Attackers at evil[.]com used it & got root. A fix is out, e.g. in 1.3."   # no live link to a named domain
assert alert.link == "https://example.org/a?b=1&c=2"
assert alert.affected == "Acme VPN 1.2 <script>" and alert.action == "Upgrade to 1.3"
assert note.guid == "telegram:8" and note.score is None                # no score: the bot does not post it

# The post: label and headline, one sentence in each paragraph, the link. "e.g." does not end a sentence.
assert bot.build_post(alert) == (
    "\U0001F7E0 HIGH 8/10: Acme VPN root RCE exploited\n\n"
    "Attackers at evil[.]com used it & got root.\n\n"
    "A fix is out, e.g. in 1.3.\n\n"
    "example.org/a?b=1&c=2")

# The card page: text from the alert cannot add HTML.
page = card.page(alert, "HIGH")
assert "Acme VPN 1.2 &lt;script&gt;" in page and "1.2 <script>" not in page
assert "20 Nov 2026, 11:18 UTC" in page and "Source: example.org" in page
print("ok")
