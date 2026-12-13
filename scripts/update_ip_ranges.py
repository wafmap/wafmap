#!/usr/bin/env python3
"""Refresh wafmap/config/ip_ranges.json from vendors' published IP lists.

Maintainer tool: run it by hand and commit the result. wafmap itself never
downloads these lists at runtime. Only edge (client-facing) IPv4 ranges are
kept, so a match means the target resolves to that vendor's edge network.

If a source fails, the vendor's previous ranges are kept and a warning is
printed, so a temporary outage never silently drops a vendor.

Keys must equal the `name` of a detection plugin in wafmap/plugins/detection.
"""
import ipaddress
import json
import sys
from datetime import date
from pathlib import Path

import requests

OUT = Path(__file__).resolve().parent.parent / "wafmap" / "config" / "ip_ranges.json"
TIMEOUT = 30


def _cloudflare(url):
    return requests.get(url, timeout=TIMEOUT).text.split()


def _cloudfront(url):
    prefixes = requests.get(url, timeout=TIMEOUT).json()["prefixes"]
    # CLOUDFRONT also lists origin-facing ranges, which clients never resolve to.
    origin = {p["ip_prefix"] for p in prefixes if p["service"] == "CLOUDFRONT_ORIGIN_FACING"}
    return [p["ip_prefix"] for p in prefixes if p["service"] == "CLOUDFRONT" and p["ip_prefix"] not in origin]


def _fastly(url):
    return requests.get(url, timeout=TIMEOUT).json()["addresses"]


def _imperva(url):
    return requests.post(url, data={"resp_format": "json"}, timeout=TIMEOUT).json()["ipRanges"]


def _bunnycdn(url):
    return requests.get(url, headers={"Accept": "application/json"}, timeout=TIMEOUT).json()


def _gcore(url):
    return requests.get(url, timeout=TIMEOUT).json()["addresses"]


def _static(ranges):
    """Ranges a vendor documents in prose rather than a machine-readable list."""
    return lambda url: list(ranges)


SOURCES = {
    "Cloudflare": ("https://www.cloudflare.com/ips-v4", _cloudflare),
    "AWS CloudFront": ("https://ip-ranges.amazonaws.com/ip-ranges.json", _cloudfront),
    "Fastly": ("https://api.fastly.com/public-ip-list", _fastly),
    "Imperva": ("https://my.imperva.com/api/integration/v1/ips", _imperva),
    "BunnyCDN": ("https://bunnycdn.com/api/system/edgeserverlist", _bunnycdn),
    "Gcore": ("https://api.gcore.com/cdn/public-ip-list", _gcore),
    # Firewall (CloudProxy) ranges from Sucuri's troubleshooting guide; the URL is the source to re-check.
    "Sucuri": ("https://docs.sucuri.net/website-firewall/sucuri-firewall-troubleshooting-guide/",
               _static(["192.88.134.0/23", "185.93.228.0/22", "66.248.200.0/22", "208.109.0.0/22"])),
    # The anycast A-record addresses Vercel assigns to apex domains (76.76.21.21 for most projects,
    # 216.198.79.1 for newer ones). Vercel draws these from a pool, so this list is not exhaustive.
    "Vercel": ("https://vercel.com/kb/guide/a-record-and-caa-with-vercel",
               _static(["76.76.21.21/32", "216.198.79.1/32"])),
    # Netlify's load balancer address for apex domains on external DNS.
    "Netlify": ("https://docs.netlify.com/manage/domains/configure-domains/configure-external-dns/",
                _static(["75.2.60.5/32"])),
}


def _collapse(entries):
    nets = []
    for entry in entries:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
        except ValueError:
            continue
        if net.version == 4:
            nets.append(net)
    return [str(n) for n in ipaddress.collapse_addresses(nets)]


def main() -> int:
    previous = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else {}
    data = {"_meta": {"generated": date.today().isoformat(), "ipv4_only": True,
                      "sources": {name: url for name, (url, _) in SOURCES.items()}}}
    failures = 0

    for name, (url, fetch) in SOURCES.items():
        try:
            ranges = _collapse(fetch(url))
            if not ranges:
                raise ValueError("no IPv4 ranges in response")
        except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
            failures += 1
            ranges = previous.get(name, [])
            print(f"WARN {name}: {exc}; keeping {len(ranges)} previous ranges", file=sys.stderr)
        data[name] = ranges
        print(f"{name}: {len(ranges)} ranges")

    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    print(f"Wrote {OUT}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
