"""The alert card: one 1600 x 900 image for each alert.

The card is an HTML page made from the alert's own fields. Chrome, with no
window, takes a picture of it. The GitHub runner has Chrome, so the bot needs
no other program and no paid service.
"""

import html
import shutil
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
FONT = HERE / "card" / "Figtree-Variable.ttf"
LOGO = HERE / "card" / "mpcvault-logo-white.svg"
CHROMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser",
           "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")

SYMBOL = (
    "M209.359 228.98C222.132 225.13 235.874 230.575 242.544 242.128C253.606 261.289 239.779 285.24 217.655 "
    "285.24L39.584 285.245C36.7241 285.245 36.129 281.207 38.8672 280.382L209.359 228.98ZM159.399 169.474C173.921 "
    "157.384 195.832 161.291 205.279 177.655C214.727 194.02 207.155 214.95 189.425 221.482L35.6914 278.117C33.335 "
    "278.985 31.5582 275.907 33.4883 274.3L159.399 169.474ZM118.332 113.194C129.395 94.0319 157.052 94.0318 168.115 "
    "113.194C174.786 124.749 172.629 139.375 162.907 148.512L33.1484 270.47C31.0645 272.428 27.8662 269.894 29.2959 "
    "267.417L118.332 113.194Z"
)

# The page loads nothing from the network (see the Content-Security-Policy line).
# The script at the end only makes the text fit.
PAGE = """<!doctype html><html><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src file:">
<style>
@font-face{font-family:Figtree;src:url('{{FONT}}');font-weight:300 900}
*{box-sizing:border-box;margin:0;padding:0}
:root{--sev:#ff453a}
body.high{--sev:#ff9f0a}
html,body{width:1600px;height:900px;overflow:hidden}
body{background:#000;color:#fff;font-family:Figtree,sans-serif;-webkit-font-smoothing:antialiased;position:relative}
.bar{position:absolute;left:0;top:0;bottom:0;width:16px;background:var(--sev)}
.mark{position:absolute;right:-170px;top:-150px;width:820px;height:820px}
.mark path{fill:#0e0e10}
.card{position:absolute;left:16px;right:0;top:0;bottom:0;padding:56px 76px 50px 72px;display:flex;flex-direction:column}
header{display:flex;justify-content:space-between;align-items:center;height:52px;flex:none}
.brand{display:flex;align-items:center;gap:16px;font-weight:700;font-size:36px;letter-spacing:-0.6px}
.brand svg{width:40px;height:40px}
.brand path{fill:#fff}
.when{font-size:25px;font-weight:500;color:#8d8d96}
.sev{margin-top:50px;display:flex;align-items:baseline;gap:20px;font-size:42px;line-height:1;font-weight:800;letter-spacing:3px;color:var(--sev);flex:none}
.sev .score{font-weight:600;letter-spacing:-0.5px;color:#fff}
h1{margin-top:22px;font-weight:600;font-size:88px;line-height:1.07;letter-spacing:-2.2px;flex:none;overflow-wrap:anywhere}
.rule{height:1px;background:#2a2a2f;margin-top:40px;flex:none}
.facts{display:grid;grid-template-columns:1fr 1fr;gap:64px;margin-top:28px;flex:1 1 0;min-height:0;overflow:hidden}
.facts h2{font-size:25px;line-height:32px;font-weight:600;color:#8d8d96}
.facts p{margin-top:8px;font-size:29px;line-height:1.38;font-weight:450;color:#d9d9de;overflow:hidden;overflow-wrap:anywhere;display:-webkit-box;-webkit-box-orient:vertical}
footer{display:flex;justify-content:space-between;align-items:center;height:40px;margin-top:24px;flex:none;font-size:25px;color:#8d8d96;font-weight:500}
footer .by{display:flex;align-items:center;gap:14px}
footer .by svg{height:30px;width:auto;display:block}
</style></head>
<body class="{{CLASS}}">
<div class="bar"></div>
<svg class="mark" viewBox="26.94 81.285 221.498 221.498"><path d="{{SYMBOL}}"/></svg>
<div class="card">
<header><div class="brand"><svg viewBox="26.94 81.285 221.498 221.498"><path d="{{SYMBOL}}"/></svg>Infosec Live</div><div class="when">{{WHEN}}</div></header>
<div class="sev">{{WORD}}<span class="score">{{SCORE}}/10</span></div>
<h1>{{TITLE}}</h1>
<div class="rule"></div>
<div class="facts"><div><h2>Affected</h2><p>{{AFFECTED}}</p></div><div><h2>What to do</h2><p>{{ACTION}}</p></div></div>
<footer><div>{{SOURCE}}</div><div class="by">by {{LOGO}}</div></footer>
</div>
<script>
// Make the text fit: the headline in 3 lines or fewer, then the two columns in the room that is left.
// If a column is still too long at the smallest size, it is cut at a full line.
// The text has its true size only when the font is loaded, so the fit starts after that.
function fit() {
  var h1 = document.querySelector('h1'), facts = document.querySelector('.facts');
  var ps = Array.prototype.slice.call(facts.querySelectorAll('p'));
  var lineHeight = function (e) { return parseFloat(getComputedStyle(e).lineHeight); };
  var lines = function (e) { return Math.round(e.getBoundingClientRect().height / lineHeight(e)); };
  var room = function (p) { return facts.getBoundingClientRect().bottom - p.getBoundingClientRect().top; };
  var over = function () { return ps.some(function (p) { return p.scrollHeight > room(p) + 1; }); };
  var ts = 88, fs = 29;
  var setTitle = function () { h1.style.fontSize = ts + 'px'; h1.style.letterSpacing = (-ts / 40) + 'px'; };
  while (lines(h1) > 3 && ts > 56) { ts -= 4; setTitle(); }
  while (over() && fs > 24) { fs -= 1; ps.forEach(function (p) { p.style.fontSize = fs + 'px'; }); }
  while (over() && ts > 56) { ts -= 4; setTitle(); }
  if (over()) ps.forEach(function (p) {
    var n = Math.max(1, Math.floor(room(p) / lineHeight(p)));
    p.style.webkitLineClamp = n; p.style.maxHeight = (n * lineHeight(p)) + 'px';
  });
}
document.fonts.load('600 88px Figtree').then(fit, fit);
</script></body></html>
"""


class CardError(Exception):
    pass


def when_text(published):
    try:
        stamp = datetime.fromisoformat(published)
    except ValueError:
        return ""
    return "%d %s, %s UTC" % (stamp.day, stamp.strftime("%b %Y"), stamp.strftime("%H:%M"))


def source_text(link):
    host = urlsplit(link).hostname or ""
    host = host[4:] if host.startswith("www.") else host
    return "Source: " + host if host else ""


def page(alert, word):
    """The HTML of the card. `word` is the severity word (CRITICAL or HIGH).

    An alert is untrusted text. Every word from it is escaped here, so that it
    cannot add HTML or a script to the page.
    """
    fields = {
        "FONT": FONT.as_uri(),
        "CLASS": "crit" if word == "CRITICAL" else "high",
        "SYMBOL": SYMBOL,
        "WHEN": html.escape(when_text(alert.published)),
        "WORD": html.escape(word),
        "SCORE": str(int(alert.score)),
        "TITLE": html.escape(alert.raw_title),
        "AFFECTED": html.escape(alert.affected),
        "ACTION": html.escape(alert.action),
        "SOURCE": html.escape(source_text(alert.link)),
        "LOGO": LOGO.read_text(encoding="utf-8"),
    }
    out = PAGE
    for key, value in fields.items():
        out = out.replace("{{%s}}" % key, value)
    return out


def find_chrome():
    for name in CHROMES:
        path = shutil.which(name)
        if path:
            return path
    raise CardError("Chrome is not installed")


def render(alert, word, png_path):
    """Write the card of this alert to png_path. Raises CardError if the image is not made."""
    chrome = find_chrome()
    png_path = Path(png_path)
    png_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as work:
        page_path = Path(work) / "card.html"
        page_path.write_text(page(alert, word), encoding="utf-8")
        shot = Path(work) / "card.png"
        try:
            subprocess.run(
                [chrome, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--force-device-scale-factor=1",
                 "--window-size=1600,900", "--virtual-time-budget=4000", "--user-data-dir=" + str(Path(work) / "profile"),
                 "--screenshot=" + str(shot), page_path.as_uri()],
                check=True, capture_output=True, timeout=90)
        except (subprocess.SubprocessError, OSError) as error:
            raise CardError("Chrome did not make the image: %s" % error)
        # A picture of the page is about 150 KB. A much smaller file is not a card.
        if not shot.exists() or shot.stat().st_size < 20000:
            raise CardError("Chrome made no image")
        shutil.copyfile(shot, png_path)
