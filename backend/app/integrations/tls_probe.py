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
