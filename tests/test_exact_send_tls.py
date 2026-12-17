"""
The exact-sending path must look like the same TLS client as the rest of the run.

A WAF or bot manager may score a client by its TLS client hello. If evasion variants went out with
another hello than the signature run, a variant could be held or let through for that reason and
not for what it changed. These tests read the hello each path really sends to a local listener
(nothing leaves the machine) and compare them field by field.
"""
import socket
import ssl
import struct
import threading

import pytest
import requests

from wafmap import exact_send

# Different on every connection, or dependent on the hello's length: not part of who the client is.
_PER_CONNECTION = {
    21,  # padding
    41,  # pre_shared_key
    51,  # key_share
}


class _HelloListener:
    """Accepts connections on loopback, keeps the first TLS record of each, then closes."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.records = []
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:  # closed
                return
            conn.settimeout(3)
            data = b""
            try:
                while len(data) < 5 or len(data) < 5 + struct.unpack_from("!H", data, 3)[0]:
                    chunk = conn.recv(65536)
                    if not chunk:
                        break
                    data += chunk
            except OSError:
                pass
            if data:  # a connection that sent nothing is an address the client moved on from
                self.records.append(data)
            conn.close()

    def close(self):
        self.sock.close()


@pytest.fixture
def listener():
    server = _HelloListener()
    yield server
    server.close()


def _parse(record: bytes) -> dict:
    """The parts of a ClientHello that identify the client."""
    assert record[0] == 0x16 and record[5] == 0x01, "not a TLS ClientHello"
    p = 9  # record header (5) + handshake header (4)
    legacy_version = struct.unpack_from("!H", record, p)[0]
    p += 2 + 32  # version, random
    session_id_length = record[p]
    p += 1 + session_id_length
    n = struct.unpack_from("!H", record, p)[0]
    p += 2
    ciphers = list(struct.unpack_from(f"!{n // 2}H", record, p))
    p += n
    compression = record[p + 1:p + 1 + record[p]]
    p += 1 + record[p]
    end = p + 2 + struct.unpack_from("!H", record, p)[0]
    p += 2
    order, contents = [], {}
    while p < end:
        kind, length = struct.unpack_from("!HH", record, p)
        order.append(kind)
        if kind not in _PER_CONNECTION:
            contents[kind] = record[p + 4:p + 4 + length].hex()
        p += 4 + length
    return {
        "legacy_version": legacy_version,
        "session_id_length": session_id_length,
        "ciphers": ciphers,
        "compression": compression.hex(),
        "extensions": order,
        "extension_contents": contents,
    }


def _hello(listener, exact: bool) -> dict:
    session = requests.Session()
    session.trust_env = False  # no proxy from the environment
    before = len(listener.records)
    with exact_send.exact_sending(session):
        prepared = session.prepare_request(requests.Request("GET", f"https://localhost:{listener.port}/"))
        if exact:
            exact_send.mark_exact(prepared)
        with pytest.raises(requests.RequestException):  # the listener never answers the handshake
            session.send(prepared, timeout=5)
    assert len(listener.records) == before + 1
    return _parse(listener.records[-1])


def test_exact_sending_sends_the_same_tls_hello_as_a_normal_request(listener):
    normal = _hello(listener, exact=False)
    exact = _hello(listener, exact=True)
    assert 0x0010 in normal["extensions"], "the normal path is expected to send ALPN"
    assert exact == normal


def test_exact_sending_keeps_certificate_and_host_name_checks():
    context = exact_send._tls_context(None)
    assert context.verify_mode == ssl.CERT_REQUIRED
    assert context.check_hostname is True
