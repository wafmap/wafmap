"""wafmap: map the CDN, WAF and bot protection in front of a site."""

from importlib import metadata as _metadata

try:
    __version__ = _metadata.version("wafmap")
except _metadata.PackageNotFoundError:  # pragma: no cover - running from a source tree
    __version__ = "dev"

PROJECT_URL = "https://github.com/wafmap/wafmap"  # source code and issues
WEBSITE_URL = "https://wafmap.com"


def user_agent() -> str:
    """wafmap's own User-Agent, the same wherever wafmap names itself: "wafmap/1.0.0 (https://wafmap.com)"."""
    return f"wafmap/{__version__} ({WEBSITE_URL})"
