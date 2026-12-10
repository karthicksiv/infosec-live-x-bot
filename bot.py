#!/usr/bin/env python3
"""Infosec Live X bot.

Reads the public page of the Infosec Live Telegram channel, builds one X post
for each new alert, and sends the post to IFTTT. An IFTTT Applet then posts it
to X. The channel has an alert as soon as it is published. The RSS feed has
the same alert later, sometimes hours later, so the bot does not read it.

    🚨 CRITICAL 9/10: <alert title>

    <description from the alert, one sentence in each paragraph>

    <source link>

Each post has an image, the alert card (card.py). The card shows the title
and the Affected and Action lines of the alert.

9 and 10 are CRITICAL (🚨), 7 and 8 are HIGH (🟠). An alert with a score below
7, or with no score, is not posted. The post is longer than 280 characters,
so the X account needs X Premium.

  python3 bot.py                      Dry run. Prints the posts. Sends nothing.
  python3 bot.py --post               Sends the new alerts to IFTTT.
  python3 bot.py --post --backfill 2  On the first live run, also sends the 2 newest alerts.
  python3 bot.py --post --resend LUKSO
                                      Sends again the alerts with LUKSO in the title.

On the first live run the bot records the alerts that are already on the page
and sends none of them. Without this rule it would post 20 old alerts at once.

Settings come from the environment, or from a .env file next to this script.
See .env.example. The script uses only the Python standard library, and
Chrome to make the image.
"""

import argparse
import html
import json
import os
import re
import subprocess
import sys
import time
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

import card

HERE = Path(__file__).resolve().parent
USER_AGENT = "infosec-live-x-bot/1.0"

# The bot stops trying an alert that IFTTT refused this many times.
MAX_ATTEMPTS = 3

# The longest post, as X counts it (see xlen). X Premium allows more. This
# limit keeps a broken alert from making a very long post.
POST_CHARS = 4000

SIREN = "\U0001F6A8"
ORANGE = "\U0001F7E0"
YELLOW = "\U0001F7E1"
GREEN = "\U0001F7E2"
ELLIPSIS = "\u2026"


# ---------------------------------------------------------------- settings

def load_env_file(path):
    """Read KEY=VALUE lines. A value already in the environment wins."""
    if not path.exists():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


def setting(name, default):
    return os.environ.get(name) or default


# ---------------------------------------------------------------- text

EMOJI = re.compile(
    "[\U0001F000-\U0001FAFF☀-➿⬀-⯿️‍⃣]"
)
TAG = re.compile(r"<[^>]+>")
URL = re.compile(r"https?://\S+")
DOTTED = re.compile(r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
SCHEME = re.compile(r"\bhttp(s?)://", re.I)
MENTION = re.compile(r"(?<![A-Za-z0-9_])[@＠](?=[A-Za-z0-9_])")
HASHTAG = re.compile(r"(?<![A-Za-z0-9_&])[#＃](?=[A-Za-z_])")


def load_tlds():
    lines = (HERE / "tlds.txt").read_text(encoding="utf-8").splitlines()
    return {l.strip().lower() for l in lines if l.strip() and not l.startswith("#")}


TLDS = load_tlds()


def clean(text):
    """HTML to plain text. Removes the emoji that the channel adds; the bot adds its own."""
    text = html.unescape(TAG.sub("", text))
    text = EMOJI.sub("", text)
    return re.sub(r"\s+", " ", text).strip()


def defang(text):
    """Write domains as example[.]com so that X does not make them links.

    An alert can name a domain that an attacker controls, and the bot must not
    link to it.
    A dotted word is a domain when one of its later parts is a real domain
    ending (tlds.txt). Version numbers and names such as Node.js do not change.
    """
    def fix(match):
        token = match.group(0)
        later_parts = token.lower().split(".")[1:]
        if any(part.isalpha() and part in TLDS for part in later_parts):
            return token.replace(".", "[.]")
        return token

    return SCHEME.sub(r"hxxp\1://", DOTTED.sub(fix, text))


def sanitize(text):
    """Make alert text safe to post: no links, no @mentions, no hashtags."""
    text = defang(text)
    text = MENTION.sub("", text)   # X rule: no unsolicited @mentions
    text = HASHTAG.sub("", text)
    return text


def xlen(text):
    """Length of a post as X counts it. A link counts as 23, an emoji as 2."""
    text = URL.sub("x" * 23, unicodedata.normalize("NFC", text))
    total = 0
    for ch in text:
        cp = ord(ch)
        single = cp <= 4351 or 8192 <= cp <= 8205 or 8208 <= cp <= 8223 or 8242 <= cp <= 8247
        total += 1 if single else 2
    return total


def with_full_stop(text):
    text = text.strip()
    return text if text.endswith((".", "!", "?")) else text + "."


# ---------------------------------------------------------------- alerts

class Alert:
    def __init__(self, guid, title, score, summary, link, published, raw_title="", affected="", action=""):
        self.guid = guid
        self.title = title
        self.score = score          # 1 to 10, or None
        self.summary = summary
        self.link = link
        self.published = published
        # For the card. An image has no links, so these keep the words as written.
        self.raw_title = raw_title or title
        self.affected = affected
        self.action = action


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


POST = re.compile(r'data-post="[^"/]+/(\d+)"')
POST_TEXT = re.compile(r'<div class="[^"]*\bjs-message_text\b[^"]*"[^>]*>(.*?)</div>', re.S)
POST_TIME = re.compile(r'<time[^>]*\bdatetime="([^"]+)"')
HREF = re.compile(r'href="(https://[^"]+)"')


def parse_channel(page_bytes):
    """Return the alerts on the public page of the Telegram channel, oldest first.

    The page shows the 20 newest posts. In a post, the first line is the
    title. The next lines are the summary, the lines that start with Score,
    Affected and Action, the source link and a share line.
    """
    # shortcut: reads the page's HTML with regular expressions, so a change in
    # Telegram's page layout stops the bot (no posts found, the run fails);
    # upgrade to the Telegram Bot API or the slower RSS feed if that happens.
    page = page_bytes.decode("utf-8", "replace")
    starts = [(match.start(), match.group(1)) for match in POST.finditer(page)]
    alerts = []
    for index, (start, number) in enumerate(starts):
        end = starts[index + 1][0] if index + 1 < len(starts) else len(page)
        block = page[start:end]
        text = POST_TEXT.search(block)
        when = POST_TIME.findall(block)
        if not text:
            continue
        lines = re.split(r"<br\s*/?>", text.group(1))
        title = clean(lines[0])
        score, link, summary = None, "", []
        facts = {"affected": "", "action": ""}
        for line in lines[1:]:
            para = clean(line)
            low = para.lower()
            if low.startswith("score:"):
                in_line = re.search(r"(\d+)\s*/\s*10", para)
                if in_line:
                    score = int(in_line.group(1))
            elif low.startswith("http"):
                href = HREF.search(line)   # an https link only
                link = link or (html.unescape(href.group(1)) if href else "")
            elif low.startswith(("affected:", "action:")):
                name, _, value = para.partition(":")
                facts[name.lower()] = value.strip()   # the card shows these two lines
            elif para and "share the channel" not in low:
                summary.append(para)
        if title:
            alerts.append(Alert(
                guid="telegram:" + number,
                title=sanitize(title),
                score=score if score is not None and 1 <= score <= 10 else None,
                summary=sanitize(" ".join(summary)),
                link=link,
                published=when[-1] if when else "",
                raw_title=title,
                affected=facts["affected"],
                action=facts["action"],
            ))
    return alerts


# ---------------------------------------------------------------- posts

def severity(score):
    """The mark and the severity word of a score.

    9 and 10 are CRITICAL, 7 and 8 are HIGH, 4 to 6 are MEDIUM, 1 to 3 are LOW.
    The bot posts only scores of MIN_SCORE (7) or higher, so the last two
    appear only if MIN_SCORE is set lower.
    """
    if score >= 9:
        return SIREN, "CRITICAL"
    if score >= 7:
        return ORANGE, "HIGH"
    if score >= 4:
        return YELLOW, "MEDIUM"
    return GREEN, "LOW"


def severity_label(score):
    """The first words of the post: a mark, a severity word and the score."""
    if score is None:
        return "ALERT"
    return "%s %s %d/10" % (severity(score) + (score,))


def shorten(text, room):
    """Cut text at a word so that it fits in `room` characters. The cut ends with an ellipsis."""
    cut = ""
    for word in text.split(" "):
        candidate = word if not cut else cut + " " + word
        if xlen(candidate) + 2 > room:   # keep room for the ellipsis
            break
        cut = candidate
    return cut.rstrip(",:;") + ELLIPSIS


NOT_AN_END = ("vs.", "e.g.", "i.e.", "etc.", "inc.", "ltd.", "no.", "u.s.", "approx.")


def sentences(text):
    """Split the description into its sentences. The words do not change."""
    parts, start = [], 0
    for gap in re.finditer(r"(?<=[.!?])\s+(?=[A-Z0-9\"'(\[])", text):
        last = text[start:gap.start()].split(" ")[-1].lower()
        if last in NOT_AN_END or re.fullmatch(r"[a-z]\.", last):
            continue   # an abbreviation or an initial, not the end of a sentence
        parts.append(text[start:gap.start()])
        start = gap.end()
    parts.append(text[start:])
    return [part for part in parts if part]


def build_post(alert):
    """The post: the label and the headline, the description, the source link.

        🚨 CRITICAL 9/10: <alert title>

        <description, one sentence in each paragraph>

        <source link>

    The description is the summary paragraph of the alert. The bot does not
    rewrite it: it only starts a new paragraph at each sentence. The post is
    longer than 280 characters, so the X account needs X Premium. If the post
    is longer than POST_CHARS, the description is cut at a word.
    """
    head = "%s: %s" % (severity_label(alert.score), alert.title)
    # The link goes out with no "https://". IFTTT replaces a link that starts
    # with "https://" with its own ift.tt short link. X makes a link from the
    # address alone and shows it in the same way.
    link = re.sub(r"^https://", "", alert.link)
    tail = "\n\n" + link if link else ""
    body = alert.summary
    room = POST_CHARS - xlen(head + tail) - 40   # 40: the empty lines between the paragraphs
    if body and xlen(body) > room:
        body = shorten(body, room)
    body = "\n\n".join(sentences(body))
    return head + ("\n\n" + body if body else "") + tail


# ---------------------------------------------------------------- card

def raw_base():
    """The public address of the files in this repo."""
    repo = os.environ.get("GITHUB_REPOSITORY") or "karthicksiv/infosec-live-x-bot"
    return "https://raw.githubusercontent.com/%s/main" % repo


def git(*args):
    subprocess.run(["git", "-C", str(HERE)] + list(args), check=True, capture_output=True, timeout=60)


def wait_for(address):
    """Wait until the image is at its public address. GitHub needs a few seconds after a push."""
    for _ in range(12):
        try:
            if fetch(address)[:4] == b"\x89PNG":
                return
        except OSError:   # not there yet, or no answer
            pass
        time.sleep(5)
    raise OSError("the image is not at %s" % address)


def make_card(alert, publish):
    """Make the image of this alert and return its address.

    IFTTT reads the image from a public address, so a live run saves the image
    to the repo (folder cards) and pushes it before it sends the post. If a
    step fails, the post gets the plain card: an alert must go out, with or
    without its own image. A dry run writes the image to the folder preview.
    """
    # shortcut: each card (about 170 KB) stays in the repo's history; move the
    # cards to another store when the repo comes near 1 GB.
    name = alert.guid.rpartition(":")[2] + ".png"
    folder = HERE / ("cards" if publish else "preview")
    try:
        card.render(alert, severity(alert.score)[1], folder / name)
        if not publish:
            return str(folder / name)
        git("add", "cards/" + name)
        if subprocess.run(["git", "-C", str(HERE), "diff", "--cached", "--quiet"]).returncode:
            git("commit", "-q", "-m", "Add alert card " + name)
        # Take in a push that someone made during this run, or the push fails.
        git("pull", "-q", "--rebase", "--autostash")
        git("push", "-q")
        address = raw_base() + "/cards/" + name
        wait_for(address)
        return address
    except (card.CardError, subprocess.SubprocessError, OSError) as error:
        print("No card for this alert (%s). The post gets the plain card." % error)
        return raw_base() + "/card/plain.png"


# ---------------------------------------------------------------- IFTTT

class PostError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status   # HTTP status, or None when there was no reply

    def stops_the_run(self):
        """True when the cause is not this alert: network, key, rate limit, IFTTT itself."""
        return self.status is None or self.status in (401, 403, 429) or self.status >= 500


def send_to_ifttt(text, image, key, event, api_base):
    """Send one post to the IFTTT Webhooks trigger.

    The Applet posts {{Value1}} to X as the text and {{Value2}} as the image.

    IFTTT answers when it has the request and posts to X after that. This call
    cannot tell if the post reached X. The Applet's activity log in IFTTT shows it.
    """
    url = "%s/trigger/%s/with/key/%s" % (
        api_base.rstrip("/"), urllib.parse.quote(event, safe=""), urllib.parse.quote(key, safe=""))
    request = urllib.request.Request(
        url,
        data=json.dumps({"value1": text, "value2": image}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": USER_AGENT},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            response.read()
    except urllib.error.HTTPError as error:
        detail = error.read().decode("utf-8", "replace")[:300]
        raise PostError("IFTTT returned HTTP %s: %s" % (error.code, detail), status=error.code)
    except urllib.error.URLError as error:
        raise PostError("IFTTT request failed: %s" % error.reason)


def load_key():
    key = os.environ.get("IFTTT_WEBHOOK_KEY", "")
    if not key:
        sys.exit("Missing setting: IFTTT_WEBHOOK_KEY. Add it to .env (see .env.example).")
    return key


# ---------------------------------------------------------------- state

def load_state(path):
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    return {"initialized": False, "alerts": {}}


def save_state(path, state):
    if len(state["alerts"]) > 1000:   # keep the file small; the page holds 20 posts
        for guid in list(state["alerts"])[:-1000]:
            del state["alerts"][guid]
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    os.replace(temp, path)


# ---------------------------------------------------------------- main

def main():
    parser = argparse.ArgumentParser(description="Post Infosec Live alerts to X through IFTTT.")
    parser.add_argument("--post", action="store_true", help="send to IFTTT (default: dry run)")
    parser.add_argument("--backfill", type=int, default=0, metavar="N",
                        help="on the first live run, send the N newest alerts")
    parser.add_argument("--resend", default="", metavar="TEXT",
                        help="send again the alerts whose title contains TEXT, and nothing else")
    parser.add_argument("--preview", type=int, default=3, metavar="N",
                        help="dry run with no state file: show the N newest alerts")
    args = parser.parse_args()

    load_env_file(HERE / ".env")
    channel_url = setting("CHANNEL_URL", "https://t.me/s/infoseclive")
    api_base = setting("IFTTT_API_BASE", "https://maker.ifttt.com")
    event = setting("IFTTT_EVENT", "infosec_alert")
    max_alerts = int(setting("MAX_ALERTS_PER_RUN", "3"))
    min_score = int(setting("MIN_SCORE", "7"))
    state_path = Path(setting("STATE_FILE", str(HERE / "state.json")))

    key = load_key() if args.post else None
    alerts = parse_channel(fetch(channel_url))
    if not alerts:
        sys.exit("No posts found on %s. Telegram may have changed the page. Nothing is sent." % channel_url)
    state = load_state(state_path)
    known = state["alerts"]

    if not state["initialized"]:
        keep = args.backfill if args.post else args.preview
        old = alerts[: len(alerts) - keep] if keep > 0 else alerts
        if args.post:
            for alert in old:
                known[alert.guid] = {"done": True, "skipped": "on the channel before first run"}
            state["initialized"] = True
            save_state(state_path, state)
            print("First live run: recorded %d alerts as already on the channel." % len(old))
        else:
            alerts = alerts[len(old):]

    pending = [a for a in alerts if not known.get(a.guid, {}).get("done")]
    if args.resend:
        # Only the named alerts, also when the record says they were sent.
        pending = [a for a in alerts if args.resend.lower() in a.title.lower()]
    batch = pending[:max_alerts]
    mode = "Live run." if args.post else "Dry run. Nothing is sent."
    print("%s New alerts: %d. In this run: %d." % (mode, len(pending), len(batch)))

    failed = 0
    for alert in batch:
        post = build_post(alert)
        print("\n=== %s  [%s]" % (alert.title, alert.published))

        too_low = alert.score is None or alert.score < min_score
        if too_low:
            print("Not posted: the score is below %d or there is no score." % min_score)
        if not args.post:
            if not too_low:
                print("--- post (%d/%d)" % (xlen(post), POST_CHARS))
                print(post)
                print("--- card: %s" % make_card(alert, publish=False))
            continue

        record = known.setdefault(alert.guid, {"done": False})
        record["title"] = alert.title
        if too_low:
            record["done"] = True
            record["skipped"] = "score below %d" % min_score
            save_state(state_path, state)
            continue
        try:
            send_to_ifttt(post, make_card(alert, publish=True), key, event, api_base)
            time.sleep(1)
        except PostError as error:
            failed += 1
            print("FAILED: %s" % error)
            if error.stops_the_run():
                print("The cause is not this alert. Stopping this run.")
                sys.exit(1)
            # The cause is this alert. Go on to the next one, so that one bad
            # alert does not block newer alerts. Try this one again next run.
            record["attempts"] = record.get("attempts", 0) + 1
            if record["attempts"] >= MAX_ATTEMPTS:
                record["done"] = True
                record["gave_up"] = True
                print("Gave up on this alert after %d tries." % MAX_ATTEMPTS)
            save_state(state_path, state)
            continue
        record["done"] = True
        record["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        save_state(state_path, state)
        print("Sent to IFTTT.")

    if failed:
        sys.exit(1)   # a failed run shows as failed in GitHub Actions


if __name__ == "__main__":
    main()
