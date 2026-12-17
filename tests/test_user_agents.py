"""The User-Agents wafmap can send: its own, and the browser ones behind `-u random`."""

import json
import re
from importlib import resources

import pytest

import wafmap

CHROME = r"AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/(\d{3})\.0\.0\.0"
SAFARI = r"AppleWebKit/605\.1\.15 \(KHTML, like Gecko\) Version/\d{2}\.\d"

# Every shape a current browser sends, whole string. Chrome and Edge show only the major version
# and a fixed platform; Firefox repeats its version after "rv:"; Safari's platform is fixed too.
BROWSER_SHAPES = {
    "Chrome, desktop": rf"Mozilla/5\.0 \((Windows NT 10\.0; Win64; x64|Macintosh; Intel Mac OS X 10_15_7|X11; Linux x86_64)\) "
                       rf"{CHROME} Safari/537\.36",
    "Edge, desktop": rf"Mozilla/5\.0 \(Windows NT 10\.0; Win64; x64\) {CHROME} Safari/537\.36 Edg/\1\.0\.0\.0",
    "Chrome, Android": rf"Mozilla/5\.0 \(Linux; Android 10; K\) {CHROME} Mobile Safari/537\.36",
    "Firefox, desktop": r"Mozilla/5\.0 \((Windows NT 10\.0; Win64; x64|Macintosh; Intel Mac OS X 10\.15|X11; Linux x86_64); "
                        r"rv:(\d{3}\.0)\) Gecko/20100101 Firefox/\2",
    "Firefox, Android": r"Mozilla/5\.0 \(Android \d{2}; Mobile; rv:(\d{3}\.0)\) Gecko/\1 Firefox/\1",
    "Safari, macOS": rf"Mozilla/5\.0 \(Macintosh; Intel Mac OS X 10_15_7\) {SAFARI} Safari/605\.1\.15",
    "Safari, iPhone": rf"Mozilla/5\.0 \(iPhone; CPU iPhone OS \d{{2}}_\d like Mac OS X\) {SAFARI} Mobile/15E148 Safari/604\.1",
}


def _browser_user_agents():
    with resources.files("wafmap.config").joinpath("useragents.json").open(encoding="utf-8") as fh:
        return [ua for group in json.load(fh).values() for ua in group]


def test_wafmap_names_itself_the_same_way_everywhere():
    from wafmap import cli, gui, rate_limiter, updates

    own = f"wafmap/{wafmap.__version__} (https://wafmap.com)"

    assert wafmap.user_agent() == own
    assert cli.DEFAULT_USER_AGENT == own
    assert gui.GUI_USER_AGENT == own
    assert rate_limiter.RATE_LIMIT_USER_AGENT == own
    assert updates._user_agent() == own


@pytest.mark.parametrize("user_agent", _browser_user_agents())
def test_each_browser_user_agent_is_one_a_browser_sends(user_agent):
    matches = [name for name, shape in BROWSER_SHAPES.items() if re.fullmatch(shape, user_agent)]

    assert len(matches) == 1, f"{user_agent!r} matches {matches or 'no browser shape'}"


def test_browser_user_agents_cover_each_family_once_per_platform():
    user_agents = _browser_user_agents()

    assert len(user_agents) == len(set(user_agents))
    for family in ("Chrome/", "Firefox/", "Version/", "Edg/"):
        assert any(family in ua for ua in user_agents), family
