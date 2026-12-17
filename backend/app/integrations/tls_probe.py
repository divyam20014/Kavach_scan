"""Pure-Python TLS protocol-support prober (Module 5.3).

Replaces the optional sslyze/testssl.sh integration: no external binary, no
subprocess, no argument array to allowlist. Protocol-version support is
enumerated directly with `ssl.SSLContext` handshakes pinned to the
guard-approved IP, using the same pinned-socket pattern as the only other
TLS code path in this application (`app.integrations.http_client`).

Certificate trust, hostname match and expiry are already checked elsewhere
(`app.scanners.webapp.probes.transport_checks`); this module only asks
"does the server complete a handshake when the client offers protocol X".

Conservative by design, same as the tool it replaces:
- no vulnerability/exploit checks (Heartbleed, ROBOT, renegotiation, CRIME);
- a connection error, timeout, or a protocol this Python/OpenSSL build
  cannot even attempt locally never becomes a protocol claim -- it is
  recorded as a note and the protocol is simply absent from `protocols`,
  never reported as offered or not offered.
"""

from __future__ import annotations

import os
import socket
import ssl
from dataclasses import dataclass, field

#: provenance label recorded in place of an external tool name/version.
PROBE_LABEL = "custom-tls-prober"

PROTOCOLS: tuple[str, ...] = ("TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3")
LEGACY = frozenset({"TLS 1.0", "TLS 1.1"})
DEFAULT_PROBE_TIMEOUT_SECONDS = 10.0

_VERSION_MAP: dict[str, ssl.TLSVersion] = {
    "TLS 1.0": ssl.TLSVersion.TLSv1,
    "TLS 1.1": ssl.TLSVersion.TLSv1_1,
    "TLS 1.2": ssl.TLSVersion.TLSv1_2,
    "TLS 1.3": ssl.TLSVersion.TLSv1_3,
}


@dataclass
class TlsProbeReport:
    tool: str = PROBE_LABEL
    protocols: dict[str, bool] = field(default_factory=dict)  # only protocols actually tested
    notes: list[str] = field(default_factory=list)

    @property
    def legacy_offered(self) -> list[str]:
        return [p for p in PROTOCOLS if p in LEGACY and self.protocols.get(p)]


def _probe_one(
    ip: str, port: int, host: str, version: ssl.TLSVersion, timeout: float
) -> bool | None:
    """Return True (accepted) / False (rejected) / None (inconclusive -- never claimed)."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        context.minimum_version = version
        context.maximum_version = version
    except ValueError:
        return None  # this OpenSSL build does not support the protocol at all
    try:
        context.set_ciphers("ALL:@SECLEVEL=0")
    except ssl.SSLError:
        pass  # best-effort widening for legacy protocols; default cipher list is fine otherwise
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return None
    try:
        sock.settimeout(timeout)
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            return tls_sock.version() is not None
    except ssl.SSLError:
        return False  # handshake failed at the protocol/record layer: not offered
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def probe_protocols(
    ip: str, port: int, host: str, *, timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS
) -> TlsProbeReport:
    """Enumerate TLS protocol-version support against a guard-pinned IP."""
    report = TlsProbeReport()
    for label in PROTOCOLS:
        result = _probe_one(ip, port, host, _VERSION_MAP[label], timeout)
        if result is None:
            report.notes.append(f"{label}: not tested (connection error or unsupported locally)")
            continue
        report.protocols[label] = result
    if not report.protocols:
        report.notes.append("no protocol could be tested against this target")
    return report


# ------------------------------------------------------------------ weak cipher suites
#
# Asked with a hand-built TLS 1.2 ClientHello rather than through `ssl`: a modern OpenSSL
# cannot offer RC4, export or DES suites at all, so "the handshake failed" would say nothing
# about the server. Only the first server message is read; no handshake is completed.

WEAK_SUITES: dict[int, str] = {
    0x0001: "NULL-MD5", 0x0002: "NULL-SHA", 0x003B: "NULL-SHA256",
    0x0003: "EXP-RC4-MD5", 0x0006: "EXP-RC2-CBC-MD5", 0x0008: "EXP-DES-CBC-SHA",
    0x0009: "DES-CBC-SHA", 0x0015: "DHE-RSA-DES-CBC-SHA",
    0x000A: "DES-CBC3-SHA", 0x0016: "DHE-RSA-DES-CBC3-SHA",
    0xC008: "ECDHE-ECDSA-DES-CBC3-SHA", 0xC012: "ECDHE-RSA-DES-CBC3-SHA",
    0x0004: "RC4-MD5", 0x0005: "RC4-SHA",
    0xC007: "ECDHE-ECDSA-RC4-SHA", 0xC011: "ECDHE-RSA-RC4-SHA",
    0x0018: "ADH-RC4-MD5", 0x001B: "ADH-DES-CBC3-SHA", 0x0034: "ADH-AES128-SHA",
    0x003A: "ADH-AES256-SHA", 0x006C: "ADH-AES128-SHA256", 0x006D: "ADH-AES256-SHA256",
    0xC018: "AECDH-AES128-SHA", 0xC019: "AECDH-AES256-SHA",
}
_CONTROL_SUITES: tuple[int, ...] = (
    0xC02B, 0xC02C, 0xC02F, 0xC030, 0xCCA8, 0xCCA9, 0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
)


@dataclass(frozen=True)
class CipherProbeReport:
    status: str  # accepted | refused | inconclusive
    detail: str


def _extension(kind: int, data: bytes) -> bytes:
    return kind.to_bytes(2, "big") + len(data).to_bytes(2, "big") + data


def _vector(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def client_hello(host: str, suites: tuple[int, ...]) -> bytes:
    name = host.encode("ascii", "ignore")
    groups = b"".join(g.to_bytes(2, "big") for g in (0x001D, 0x0017, 0x0018, 0x0019, 0x0100))
    schemes = b"".join(
        s.to_bytes(2, "big")
        for s in (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201)
    )
    extensions = (
        _extension(0, _vector(b"\x00" + _vector(name)))
        + _extension(10, _vector(groups))
        + _extension(11, b"\x01\x00")
        + _extension(13, _vector(schemes))
        + _extension(0xFF01, b"\x00")
    )
    body = (
        b"\x03\x03" + os.urandom(32) + b"\x00"
        + _vector(b"".join(s.to_bytes(2, "big") for s in suites))
        + b"\x01\x00" + _vector(extensions)
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + _vector(handshake)


def _read_exactly(sock: socket.socket, n: int) -> bytes:
    out = b""
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            break
        out += chunk
    return out


def _ask(ip: str, port: int, host: str, suites: tuple[int, ...], timeout: float) -> int | str:
    """The suite the server selected, or "refused" / "unreachable"."""
    try:
        sock = socket.create_connection((ip, port), timeout=timeout)
    except OSError:
        return "unreachable"
    try:
        sock.settimeout(timeout)
        sock.sendall(client_hello(host, suites))
        header = _read_exactly(sock, 5)
        if len(header) < 5 or header[0] != 0x16:  # closed, or an alert
            return "refused"
        record = _read_exactly(sock, min(int.from_bytes(header[3:5], "big"), 16384))
        # handshake type 2 = ServerHello: type(1) length(3) version(2) random(32) session id
        if len(record) < 39 or record[0] != 2:
            return "refused"
        at = 39 + record[38]
        if len(record) < at + 2:
            return "refused"
        return int.from_bytes(record[at : at + 2], "big")
    except ConnectionResetError:
        return "refused"
    except OSError:
        return "unreachable"
    finally:
        sock.close()


def probe_weak_ciphers(
    ip: str, port: int, host: str, *, timeout: float = DEFAULT_PROBE_TIMEOUT_SECONDS
) -> CipherProbeReport:
    control = _ask(ip, port, host, _CONTROL_SUITES, timeout)
    if not isinstance(control, int):
        return CipherProbeReport(
            "inconclusive",
            "The server did not answer an ordinary TLS 1.2 handshake, so a refusal of weak "
            "suites would prove nothing. If it is TLS 1.3 only, verify with SSL Labs.",
        )
    accepted: list[str] = []
    remaining = list(WEAK_SUITES)
    while remaining and len(accepted) < 6:
        answer = _ask(ip, port, host, tuple(remaining), timeout)
        if answer == "unreachable":
            return CipherProbeReport("inconclusive", "The connection failed during the probe.")
        if not isinstance(answer, int) or answer not in remaining:
            break
        accepted.append(WEAK_SUITES[answer])
        remaining.remove(answer)
    if accepted:
        return CipherProbeReport("accepted", "accepts " + ", ".join(accepted))
    return CipherProbeReport(
        "refused",
        f"refused all {len(WEAK_SUITES)} NULL, export, DES, 3DES, RC4 and anonymous suites",
    )
