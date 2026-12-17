"""
wafmap's own TLS client fingerprint (JA4), shown in reports.

Many WAFs and bot managers log a JA4 for every client and can match rules on it. A report that
carries the JA4 wafmap sent lets the site's owner find the run in those logs, or exempt it from
bot rules for the length of a test, so the result describes the WAF and not the bot protection.

JA4 is FoxIO's TLS client fingerprint (the method is published under BSD 3-Clause). It is worked
out from the TLS client hello alone: the TLS version, whether a server name is sent, how many
cipher suites and extensions there are, the first ALPN value, and two hashes over the sorted
cipher suites and over the sorted extensions plus the signature algorithms. This module follows
the published description; no code is taken from another implementation.

Nothing is sent to find it out. Python's TLS library writes the client hello into memory
(`ssl.MemoryBIO`) with the TLS settings the run's requests use (`exact_send.tls_settings`), and
the hello is read from there. The value depends on the Python and OpenSSL that wafmap runs on, so
it is worked out on each machine and never written down as a constant.

What it can't know: a proxy that opens its own TLS connection to the site (an intercepting proxy)
shows the site the proxy's fingerprint, not this one.
"""
import hashlib
import ssl
import struct
import urllib.parse
from functools import lru_cache
from typing import Iterable, Optional, Sequence

from .exact_send import tls_settings

# Reserved values a client may add anywhere to keep servers tolerant (RFC 8701): never counted.
_GREASE = frozenset(0x0A0A + 0x1010 * i for i in range(16))
_VERSIONS = {0x0304: "13", 0x0303: "12", 0x0302: "11", 0x0301: "10", 0x0300: "s3", 0x0002: "s2"}
_ASCII_ALNUM = frozenset(b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")
_SERVER_NAME, _SIGNATURE_ALGORITHMS, _ALPN, _SUPPORTED_VERSIONS = 0x0000, 0x000D, 0x0010, 0x002B
_NO_HASH = "000000000000"


def _hex_list(values: Iterable[int]) -> str:
    return ",".join(f"{v:04x}" for v in values)


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("ascii")).hexdigest()[:12]


def alpn_characters(first_value: Optional[bytes]) -> str:
    """The two ALPN characters of a JA4: first and last of the first ALPN value, "00" without one."""
    if not first_value:
        return "00"
    if first_value[0] in _ASCII_ALNUM and first_value[-1] in _ASCII_ALNUM:
        return chr(first_value[0]) + chr(first_value[-1])
    as_hex = first_value.hex()
    return as_hex[0] + as_hex[-1]


def ja4(version: int, server_name: bool, ciphers: Sequence[int], extensions: Sequence[int],
        first_alpn: Optional[bytes], signature_algorithms: Sequence[int]) -> str:
    """
    The JA4 of a TLS-over-TCP client hello, from its parts. `version` is the highest of the
    supported versions, or the hello's own version without that extension. Ciphers, extensions and
    signature algorithms are in the order sent; reserved (GREASE) values are dropped here.
    """
    ciphers = [c for c in ciphers if c not in _GREASE]
    extensions = [e for e in extensions if e not in _GREASE]
    signature_algorithms = [s for s in signature_algorithms if s not in _GREASE]
    first = (f"t{_VERSIONS.get(version, '00')}{'d' if server_name else 'i'}"
             f"{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{alpn_characters(first_alpn)}")
    cipher_hash = _hash(_hex_list(sorted(ciphers))) if ciphers else _NO_HASH
    hashed = sorted(e for e in extensions if e not in (_SERVER_NAME, _ALPN))
    if not hashed:
        extension_hash = _NO_HASH
    elif signature_algorithms:
        extension_hash = _hash(_hex_list(hashed) + "_" + _hex_list(signature_algorithms))
    else:
        extension_hash = _hash(_hex_list(hashed))
    return f"{first}_{cipher_hash}_{extension_hash}"


def _handshake(data: bytes) -> bytes:
    """The first handshake message in a run of TLS records (a hello may span more than one)."""
    message, p = b"", 0
    while p + 5 <= len(data) and data[p] == 0x16:
        length = struct.unpack_from("!H", data, p + 3)[0]
        message += data[p + 5:p + 5 + length]
        p += 5 + length
    if len(message) < 4 or message[0] != 0x01:
        raise ValueError("not a TLS client hello")
    size = int.from_bytes(message[1:4], "big")
    if len(message) < 4 + size:
        raise ValueError("the client hello is cut short")
    return message[4:4 + size]


def ja4_of_client_hello(data: bytes) -> str:
    """The JA4 of a client hello, given the TLS record(s) that carry it. ValueError if it isn't one."""
    try:
        hello = _handshake(data)
        version = struct.unpack_from("!H", hello, 0)[0]
        p = 2 + 32
        p += 1 + hello[p]  # session id
        size = struct.unpack_from("!H", hello, p)[0]
        ciphers = list(struct.unpack_from(f"!{size // 2}H", hello, p + 2))
        p += 2 + size
        p += 1 + hello[p]  # compression methods
        extensions, first_alpn, signature_algorithms, server_name = [], None, [], False
        if p < len(hello):
            end = p + 2 + struct.unpack_from("!H", hello, p)[0]
            p += 2
            while p + 4 <= end:
                kind, length = struct.unpack_from("!HH", hello, p)
                body = hello[p + 4:p + 4 + length]
                p += 4 + length
                extensions.append(kind)
                if kind == _SERVER_NAME:
                    server_name = True
                elif kind == _ALPN and first_alpn is None and len(body) >= 3:
                    first_alpn = body[3:3 + body[2]]
                elif kind == _SIGNATURE_ALGORITHMS and len(body) >= 2:
                    signature_algorithms = list(struct.unpack_from(f"!{(len(body) - 2) // 2}H", body, 2))
                elif kind == _SUPPORTED_VERSIONS and body:
                    offered = [v for v in struct.unpack_from(f"!{body[0] // 2}H", body, 1) if v not in _GREASE]
                    if offered:
                        version = max(offered)
    except (IndexError, struct.error) as exc:
        raise ValueError("the client hello can't be read") from exc
    return ja4(version, server_name, ciphers, extensions, first_alpn, signature_algorithms)


def client_hello(host: str) -> bytes:
    """The TLS client hello wafmap sends to `host`, written into memory. Nothing is sent."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = tls_settings().wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:  # it has written its hello and now waits for the server's
        pass
    return outgoing.read()


@lru_cache(maxsize=64)
def _host_ja4(host: str) -> Optional[str]:
    try:
        return ja4_of_client_hello(client_hello(host))
    except Exception:  # a report is never lost over this: no value, no row
        return None


def client_ja4(url: object) -> Optional[str]:
    """
    The JA4 of the TLS client hello wafmap sends to this URL's host, or None when there is none to
    give: the URL isn't https, or the hello couldn't be worked out. An address in place of a host
    name gives the form without a server name, as on the wire.
    """
    try:
        parts = urllib.parse.urlsplit(str(url))
        if parts.scheme.lower() != "https" or not parts.hostname:
            return None
        return _host_ja4(parts.hostname)
    except ValueError:
        return None
