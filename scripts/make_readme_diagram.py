#!/usr/bin/env python3
"""Draw the README's "How it works" diagram as light and dark SVGs.

Maintainer tool: edit the wording or layout here, run it, and commit the result.
It writes assets/light/how-it-works.svg and assets/dark/how-it-works.svg, which
the README swaps with <picture> to match the reader's theme. Text uses system
fonts only: GitHub shows SVGs as images and will not load web fonts in them.

    python scripts/make_readme_diagram.py
"""
import sys
from pathlib import Path
from xml.sax.saxutils import escape

W, H = 1010, 470
SANS = '-apple-system, BlinkMacSystemFont, &quot;Segoe UI&quot;, Helvetica, Arial, sans-serif'
MONO = 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace'

PALETTES = {
    "dark": dict(bg="#080F26", card="#0f1937", band="#142143", line="#243156", text="#eef2f8",
                 muted="#9aa5c0", accent="#00DABC", blocked="#8fb0ff", through="#e57a62", neutral="#c6cee0"),
    "light": dict(bg="#ffffff", card="#f4f6fb", band="#eaeef7", line="#d3d9e6", text="#080F26",
                  muted="#56617f", accent="#00806f", blocked="#3559c7", through="#c4472b", neutral="#56617f"),
}

# Where requests travel: the site's layers, left to right.
BANDS = [("CDN / edge", 360), ("WAF", 452), ("Bot", 544), ("Your app", 636)]
BAND_W, BAND_TOP, BAND_BOTTOM = 84, 50, 418
APP_X = 636 + BAND_W  # right edge of the app band
RESULT_X = 746


def text(x, y, s, size=13, fill="text", weight="normal", family=SANS, anchor="start"):
    return (f'<text x="{x}" y="{y}" font-family="{family}" font-size="{size}" font-weight="{weight}" '
            f'fill="{{{fill}}}" text-anchor="{anchor}">{escape(s)}</text>')


def arrow(x1, x2, y, color, end="head", dash=False):
    """A request travelling right. end='head' arrives; end='stop' is refused at x2."""
    d = ' stroke-dasharray="5 5"' if dash else ""
    parts = [f'<line x1="{x1}" y1="{y}" x2="{x2 - (8 if end == "head" else 0)}" y2="{y}" '
             f'stroke="{{{color}}}" stroke-width="2.5" stroke-linecap="round"{d}/>']
    if end == "head":
        parts.append(f'<path d="M{x2 - 10},{y - 6} L{x2},{y} L{x2 - 10},{y + 6} Z" fill="{{{color}}}"/>')
    else:  # a wall: the layer answers instead of passing the request on
        parts.append(f'<line x1="{x2}" y1="{y - 9}" x2="{x2}" y2="{y + 9}" stroke="{{{color}}}" '
                     f'stroke-width="4" stroke-linecap="round"/>')
    return "".join(parts)


def lane(y, command, sub, result_lines):
    out = [
        f'<rect x="24" y="{y - 46}" width="262" height="92" rx="12" fill="{{card}}" stroke="{{line}}"/>',
        text(42, y - 12, command, size=17, fill="accent", weight="700", family=MONO),
        text(42, y + 14, sub[0], size=13.5, fill="muted"),
    ]
    if len(sub) > 1:
        out.append(text(42, y + 32, sub[1], size=13.5, fill="muted"))
    for i, (line_text, color, weight) in enumerate(result_lines):
        out.append(text(RESULT_X, y - 14 + i * 20, line_text, size=14, fill=color, weight=weight))
    return out


def diagram():
    els = [f'<rect width="{W}" height="{H}" rx="18" fill="{{bg}}"/>']
    # The site's layers.
    for name, x in BANDS:
        els.append(f'<rect x="{x}" y="{BAND_TOP}" width="{BAND_W}" height="{BAND_BOTTOM - BAND_TOP}" rx="10" '
                   f'fill="{{band}}" stroke="{{line}}"/>')
        els.append(text(x + BAND_W / 2, BAND_TOP + 22, name, size=12.5, fill="muted", weight="600", anchor="middle"))
    els.append(text(24, 34, "wafmap sends", size=12.5, fill="muted", weight="600"))
    els.append(text(360, 34, "through the layers in front of the site", size=12.5, fill="muted", weight="600"))
    els.append(text(RESULT_X, 34, "and reports", size=12.5, fill="muted", weight="600"))

    # 1. discover: one ordinary request, fingerprinted at every layer it passes.
    y = 128
    els += lane(y, "discover", ["1 ordinary request and a DNS lookup"],
                [("which vendors protect it", "text", "600"),
                 ("Cloudflare: CDN, confirmed", "muted", "normal"),
                 ("from headers, cookies, DNS, IPs", "muted", "normal")])
    els.append(arrow(286, APP_X - 6, y, "neutral"))
    for _, x in BANDS[:3]:
        cx = x + BAND_W / 2
        els.append(f'<circle cx="{cx}" cy="{y}" r="7" fill="{{bg}}" stroke="{{accent}}" stroke-width="2.5"/>')
    els.append(text(402, y + 26, "each layer leaves traces in the answer", size=12, fill="muted"))

    # 2. signatures: a normal request first, then each attack payload.
    y = 250
    els += lane(y, "signatures", ["a normal request, then", "each attack payload"],
                [("which payloads get past the WAF", "text", "600"),
                 ("blocked", "blocked", "700"),
                 ("got through", "through", "700")])
    els.append(arrow(286, 494, y - 12, "blocked", end="stop"))
    els.append(text(506, y - 8, "blocked", size=12, fill="blocked", weight="700"))
    els.append(arrow(286, APP_X - 6, y + 14, "through"))
    els.append(text(560, y + 34, "got through", size=12, fill="through", weight="700"))

    # 3. rate-limit: a burst at a fixed rate, refused at the edge once over the limit.
    y = 372
    els += lane(y, "rate-limit", ["a burst at a fixed rate", "(up to 50 a second for 60 s)"],
                [("whether it rate-limits", "text", "600"),
                 ("limited from request 5", "blocked", "700"),
                 ("about 5 requests per 10 s", "muted", "normal")])
    els.append(arrow(286, APP_X - 6, y - 12, "neutral", dash=True))
    els.append(text(560, y - 20, "requests 1 to 4", size=12, fill="muted", anchor="start"))
    els.append(arrow(286, 402, y + 14, "blocked", end="stop"))
    els.append(text(300, y + 36, "HTTP 429 from request 5", size=12, fill="blocked", weight="700"))

    els.append(text(24, H - 18, "Results show in the terminal or the web UI (wafmap-gui), and save as HTML or JSON reports.",
                    size=12.5, fill="muted"))
    body = "\n  ".join(els)
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" role="img" '
            f'aria-labelledby="t d">\n  <title id="t">How wafmap works</title>\n  <desc id="d">wafmap sends requests '
            f'through the CDN, WAF and bot protection in front of a site. discover sends one ordinary request and '
            f'names the vendors; signatures sends attack payloads and reports which were blocked and which got '
            f'through; rate-limit sends a burst and reports when the site starts limiting it.</desc>\n  {body}\n</svg>\n')


if __name__ == "__main__":
    # Default: the repository's assets folder. An argument writes elsewhere, e.g. to preview.
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent / "assets"
    for theme, colors in PALETTES.items():
        svg = diagram()
        for key, value in colors.items():
            svg = svg.replace("{" + key + "}", value)
        assert "{" not in svg, "unfilled colour"
        (out / theme).mkdir(parents=True, exist_ok=True)
        (out / theme / "how-it-works.svg").write_text(svg, encoding="utf-8")
        print(out / theme / "how-it-works.svg")
