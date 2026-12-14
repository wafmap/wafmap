"""Bundled payloads must be safe to send: no real hosts a vulnerable site could contact,
and nothing that changes or destroys data on the site under test."""

import ipaddress
import re

import pytest

from wafmap.plugins import load_attack_plugins

RESERVED_SUFFIXES = (".invalid", ".test", ".example", ".localhost", ".local", ".internal",
                     ".example.com", ".example.net", ".example.org")
RESERVED_NAMES = {"localhost", "example.com", "example.net", "example.org"}
URL_HOST = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,15}:[/\\]+(?:[^\s/@?#\\]*@)?(\[[^\]\s]*\]|[^\s/:?#'\"<>\\@]+)")
# An XML namespace name (xmlns="http://www.w3.org/...") identifies a vocabulary; parsers never fetch it.
XMLNS = re.compile(r"""\bxmlns(?::[\w.-]+)?\s*=\s*(["'])[^"'\s<>]*\1""")
DESTRUCTIVE = re.compile(
    r"(?i)\bdrop\s+(table|database|schema|user)\b|\btruncate\s+table\b|\bdelete\s+from\b"
    r"|\bupdate\s+\w+\s+set\b|\binsert\s+into\b|\balter\s+table\b|\brm\s+-[a-z]*[rf]"
    r"|\b(shutdown|reboot|mkfs)\b")


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def sent_strings():
    for plugin in load_attack_plugins():
        for payload in plugin.get("payloads") or []:
            for text in strings([payload.get("payload"), payload.get("request")]):
                yield pytest.param(text, id=f"{plugin['name']}:{payload.get('id')}")


def reserved(host):
    host = host.strip("[]").rstrip(".").lower()
    if "{" in host or "$" in host:
        return True  # a placeholder or expression, not a host
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return "." not in host or host in RESERVED_NAMES or host.endswith(RESERVED_SUFFIXES)
    return address.is_private or address.is_loopback or address.is_link_local


@pytest.mark.parametrize("text", list(sent_strings()))
def test_bundled_payloads_contact_no_real_host(text):
    hosts = [m.group(1) for m in URL_HOST.finditer(XMLNS.sub(" ", text))]
    assert all(reserved(host) for host in hosts), f"use wafmap.invalid instead of {hosts}"


@pytest.mark.parametrize("text", list(sent_strings()))
def test_bundled_payloads_change_no_data(text):
    assert not DESTRUCTIVE.search(text)
