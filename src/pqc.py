"""Post-quantum TLS key-exchange readiness probe.

Neither the linked OpenSSL nor SSLyze's nassl can offer hybrid ML-KEM groups, so this
module writes a minimal TLS 1.3 ClientHello itself. The hello advertises groups but
sends no key share: a TLS 1.3 server must answer with a HelloRetryRequest that names
the group it selected, or with an alert. The connection is closed right after that
first server message, so no key material is generated and no cryptography is needed.
"""

from __future__ import annotations

import hashlib
import os
import socket
import struct
from collections.abc import Callable
from dataclasses import dataclass

from .models import PqcObservation, PqcStatus

# IANA TLS Supported Groups (draft-ietf-tls-ecdhe-mlkem, draft-tls-westerbaan-xyber768d00).
X25519MLKEM768 = 0x11EC
SECP256R1MLKEM768 = 0x11EB
SECP384R1MLKEM1024 = 0x11ED
X25519KYBER768_DRAFT = 0x6399
X25519, SECP256R1, SECP384R1, SECP521R1 = 0x001D, 0x0017, 0x0018, 0x0019

GROUP_NAMES = {
    X25519MLKEM768: "X25519MLKEM768",
    SECP256R1MLKEM768: "SecP256r1MLKEM768",
    SECP384R1MLKEM1024: "SecP384r1MLKEM1024",
    X25519KYBER768_DRAFT: "X25519Kyber768Draft00",
    X25519: "x25519",
    SECP256R1: "secp256r1",
    SECP384R1: "secp384r1",
    SECP521R1: "secp521r1",
}
HYBRID_GROUPS = (X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024)
CLASSICAL_GROUPS = (X25519, SECP256R1, SECP384R1, SECP521R1)

_HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()
_TLS13_SUITES = (0x1301, 0x1302, 0x1303)
# TLS 1.2 suites let a server without TLS 1.3 answer with a ServerHello instead of an
# alert, so "no TLS 1.3" is observed rather than inferred.
_TLS12_SUITES = (0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D, 0xC013, 0xC014)
_SIGNATURE_ALGORITHMS = (
    0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
)  # fmt: skip
_ALERTS = {
    0: "close_notify",
    10: "unexpected_message",
    40: "handshake_failure",
    47: "illegal_parameter",
    50: "decode_error",
    70: "protocol_version",
    71: "insufficient_security",
    80: "internal_error",
    86: "inappropriate_fallback",
    109: "missing_extension",
    112: "unrecognized_name",
}
_MAX_READ = 16_384

OpenSocket = Callable[[], socket.socket]


@dataclass(frozen=True, slots=True)
class ProbeResult:
    """Outcome of one ClientHello.

    kind: ``group`` (TLS 1.3 server selected ``group``), ``legacy`` (server negotiated
    ``version`` below TLS 1.3), ``alert``, ``closed`` (clean EOF before any reply),
    ``reset`` (TCP reset after the hello) or ``error`` (transport failure or unparseable
    reply; never conclusive).
    """

    kind: str
    group: int | None = None
    version: int | None = None
    detail: str = ""


def _extension(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def _u16_list(values: tuple[int, ...]) -> bytes:
    return struct.pack(f"!{len(values) + 1}H", len(values) * 2, *values)


def build_client_hello(host: str | None, groups: tuple[int, ...]) -> bytes:
    extensions = b""
    if host:
        name = host.encode("idna")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        extensions += _extension(0, struct.pack("!H", len(entry)) + entry)
    extensions += _extension(10, _u16_list(groups))
    extensions += _extension(11, b"\x01\x00")
    extensions += _extension(13, _u16_list(_SIGNATURE_ALGORITHMS))
    extensions += _extension(23, b"")
    extensions += _extension(43, b"\x04\x03\x04\x03\x03")
    extensions += _extension(45, b"\x01\x01")
    extensions += _extension(51, b"\x00\x00")
    extensions += _extension(0xFF01, b"\x00")
    body = (
        b"\x03\x03"
        + os.urandom(32)
        + b"\x20"
        + os.urandom(32)
        + _u16_list(_TLS13_SUITES + _TLS12_SUITES)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions))
        + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _parse_server_hello(body: bytes) -> ProbeResult:
    try:
        legacy_version = struct.unpack_from("!H", body, 0)[0]
        random = body[2:34]
        offset = 35 + body[34]
        offset += 3  # cipher suite and compression method
        if offset > len(body):
            raise IndexError
        version, group = legacy_version, None
        if offset + 2 <= len(body):
            end = offset + 2 + struct.unpack_from("!H", body, offset)[0]
            offset += 2
            while offset + 4 <= end:
                kind, length = struct.unpack_from("!HH", body, offset)
                data = body[offset + 4 : offset + 4 + length]
                if kind == 43 and length == 2:
                    version = struct.unpack("!H", data)[0]
                elif kind == 51 and length >= 2:
                    group = struct.unpack_from("!H", data, 0)[0]
                offset += 4 + length
    except (IndexError, struct.error):
        return ProbeResult("error", detail="malformed ServerHello")
    if version == 0x0304:
        if group is None:
            return ProbeResult("error", detail="TLS 1.3 ServerHello without key_share")
        detail = "hello-retry-request" if random == _HRR_RANDOM else "server-hello"
        return ProbeResult("group", group=group, version=version, detail=detail)
    return ProbeResult("legacy", version=version, detail=f"negotiated 0x{version:04x}")


def read_first_message(sock: socket.socket) -> ProbeResult:
    """Read records until the first handshake message or alert; never past _MAX_READ."""
    buffer = b""
    handshake = b""
    while len(buffer) < _MAX_READ:
        while len(buffer) >= 5:
            content_type, length = buffer[0], struct.unpack_from("!H", buffer, 3)[0]
            if buffer[1] != 0x03 or content_type not in {0x15, 0x16}:
                return ProbeResult("error", detail="non-TLS response")
            if len(buffer) < 5 + length:
                break
            fragment, buffer = buffer[5 : 5 + length], buffer[5 + length :]
            if content_type == 0x15:
                if len(fragment) < 2:
                    return ProbeResult("error", detail="truncated alert")
                name = _ALERTS.get(fragment[1], f"alert-{fragment[1]}")
                return ProbeResult("alert", detail=name)
            handshake += fragment
            if len(handshake) >= 4:
                if handshake[0] != 2:
                    return ProbeResult("error", detail="unexpected handshake message")
                size = int.from_bytes(handshake[1:4], "big")
                if len(handshake) >= 4 + size:
                    return _parse_server_hello(handshake[4 : 4 + size])
        chunk = sock.recv(4096)
        if not chunk:
            if buffer or handshake:
                return ProbeResult("error", detail="connection closed mid-record")
            return ProbeResult("closed", detail="closed-after-hello")
        buffer += chunk
    return ProbeResult("error", detail="response exceeded read bound")


def run_probe(open_socket: OpenSocket, host: str | None, groups: tuple[int, ...]) -> ProbeResult:
    try:
        sock = open_socket()
    except OSError as error:
        return ProbeResult("error", detail=f"connect: {type(error).__name__}")
    try:
        sock.sendall(build_client_hello(host, groups))
        return read_first_message(sock)
    except TimeoutError:
        return ProbeResult("error", detail="timeout")
    except ConnectionResetError:
        return ProbeResult("reset", detail="reset-after-hello")
    except OSError as error:
        return ProbeResult("error", detail=f"transport: {type(error).__name__}")
    finally:
        sock.close()


def _rejection(result: ProbeResult) -> str | None:
    """A conclusive "the offered groups were not accepted" reason, else None.

    Only meaningful once the baseline handshake succeeded on the same endpoint: some
    servers and middleboxes reset the connection instead of sending an alert.
    """
    if result.kind in {"legacy", "alert", "closed", "reset"}:
        return result.detail
    return None


def probe_pqc(open_socket: OpenSocket, host: str | None, ip: str) -> PqcObservation:
    """Classify post-quantum key-exchange readiness with at most four handshakes."""
    baseline = run_probe(open_socket, host, CLASSICAL_GROUPS)
    if baseline.kind == "legacy":
        return PqcObservation(
            PqcStatus.NO_TLS13, ip, tls13=False, reason=f"TLS 1.3 not offered ({baseline.detail})"
        )
    if baseline.kind != "group" or baseline.group not in CLASSICAL_GROUPS:
        reason = baseline.detail or baseline.kind
        return PqcObservation(PqcStatus.INCONCLUSIVE, ip, reason=f"baseline handshake: {reason}")

    hybrid = run_probe(open_socket, host, HYBRID_GROUPS)
    if hybrid.kind == "reset":
        # One reset can be transient; a repeated one after a good baseline is a refusal.
        hybrid = run_probe(open_socket, host, HYBRID_GROUPS)
    if hybrid.kind == "group" and hybrid.group in HYBRID_GROUPS:
        offered = (hybrid.group, *CLASSICAL_GROUPS)
        preference = run_probe(open_socket, host, offered)
        preferred = (
            GROUP_NAMES[preference.group]
            if preference.kind == "group" and preference.group in offered
            else None
        )
        status = (
            PqcStatus.PQ_PREFERRED
            if preference.group == hybrid.group and preferred
            else PqcStatus.PQ_SUPPORTED
        )
        return PqcObservation(
            status,
            ip,
            tls13=True,
            pq_group=GROUP_NAMES[hybrid.group],
            preferred_group=preferred,
            reason="" if preferred else f"preference probe: {preference.detail or 'failed'}",
        )
    rejected = _rejection(hybrid)
    if rejected is None:
        return PqcObservation(
            PqcStatus.INCONCLUSIVE,
            ip,
            tls13=True,
            reason=f"hybrid probe: {hybrid.detail or hybrid.kind}",
        )
    draft = run_probe(open_socket, host, (X25519KYBER768_DRAFT,))
    draft_supported = (
        True
        if draft.kind == "group" and draft.group == X25519KYBER768_DRAFT
        else False
        if _rejection(draft) is not None
        else None
    )
    return PqcObservation(
        PqcStatus.CLASSICAL_ONLY,
        ip,
        tls13=True,
        preferred_group=GROUP_NAMES.get(baseline.group or 0),
        draft_kyber=draft_supported,
        reason=f"hybrid ML-KEM groups rejected ({rejected})",
    )


__all__ = ["build_client_hello", "probe_pqc", "read_first_message", "run_probe"]
