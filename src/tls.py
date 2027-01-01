"""Pinned SSLyze adapter that immediately translates results to scanner models."""

from __future__ import annotations

import ipaddress
import math
import socket
import ssl
import warnings
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from sslyze import (  # type: ignore[attr-defined]
    ScanCommand,
    Scanner,
    ServerNetworkConfiguration,
    ServerNetworkLocation,
    ServerScanRequest,
)
from sslyze.scanner.scan_command_attempt import ScanCommandAttemptStatusEnum

from .checks.registry import RULES
from .config import ScannerConfig
from .models import CheckExecution, Finding, PqcObservation, PqcStatus
from .pqc import probe_pqc
from .targets import AddressPolicy, NormalizedTarget, resolve_allowed
from .tls_transport import PinnedConnector, pinned_connector, tls_connections
from .traffic import TrafficController


@dataclass(frozen=True, slots=True)
class TlsEvidence:
    complete: bool
    errors: tuple[str, ...] = ()
    pqc: PqcObservation | None = None


_INVENTORY_COMMANDS = {
    ScanCommand.CERTIFICATE_INFO,
    ScanCommand.SSL_2_0_CIPHER_SUITES,
    ScanCommand.SSL_3_0_CIPHER_SUITES,
    ScanCommand.TLS_1_0_CIPHER_SUITES,
    ScanCommand.TLS_1_1_CIPHER_SUITES,
    ScanCommand.TLS_1_2_CIPHER_SUITES,
    ScanCommand.TLS_1_3_CIPHER_SUITES,
    ScanCommand.TLS_COMPRESSION,
}
_VULNERABILITY_COMMANDS = {
    ScanCommand.OPENSSL_CCS_INJECTION,
    ScanCommand.TLS_FALLBACK_SCSV,
    ScanCommand.HEARTBLEED,
    ScanCommand.ROBOT,
    ScanCommand.SESSION_RENEGOTIATION,
}


def _finding(rule_id: str, target: NormalizedTarget, evidence: str) -> Finding:
    rule = RULES[rule_id]
    return Finding.create(
        rule.rule_id,
        target.url,
        rule.severity,
        rule.title,
        confidence=rule.confidence,
        description=rule.description,
        recommendation=rule.recommendation,
        evidence=evidence,
    )


def _certificate_profile(leaf: Any) -> tuple[str | None, str | None]:
    """Leaf key and signature algorithm labels for the post-quantum inventory."""
    oid = leaf.signature_algorithm_oid
    signature = getattr(oid, "_name", None) or oid.dotted_string
    try:
        key = leaf.public_key()
    except (UnsupportedAlgorithm, ValueError):
        key_oid = getattr(leaf, "public_key_algorithm_oid", None)
        return (
            getattr(key_oid, "_name", None) or getattr(key_oid, "dotted_string", None)
        ), signature
    if isinstance(key, rsa.RSAPublicKey):
        label = f"RSA-{key.key_size}"
    elif isinstance(key, ec.EllipticCurvePublicKey):
        label = f"EC-{key.curve.name}"
    elif isinstance(key, ed25519.Ed25519PublicKey):
        label = "Ed25519"
    elif isinstance(key, ed448.Ed448PublicKey):
        label = "Ed448"
    elif isinstance(key, dsa.DSAPublicKey):
        label = f"DSA-{key.key_size}"
    else:
        label = type(key).__name__
    return label, signature


def _peer_certificate(sock: socket.socket, server_name: str | None) -> bytes | None:
    """Leaf certificate of one ordinary TLS handshake; no application data is sent.

    Verification is off on purpose: this only inventories the certificate, including
    expired or self-signed ones, and the connection is closed right after.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    # A memory BIO keeps the socket object, whose close() releases the traffic lease.
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_name)
    for _ in range(64):
        try:
            tls.do_handshake()
            return tls.getpeercert(binary_form=True)
        except ssl.SSLWantReadError:
            pending = outgoing.read()
            if pending:
                sock.sendall(pending)
            received = sock.recv(16_384)
            if not received:
                return None
            incoming.write(received)
    return None


def pqc_findings(target: NormalizedTarget, pqc: PqcObservation | None) -> tuple[Finding, ...]:
    if pqc is None:
        return ()
    if pqc.status in {PqcStatus.CLASSICAL_ONLY, PqcStatus.NO_TLS13}:
        evidence = pqc.reason
        if pqc.draft_kyber:
            evidence += "; only the withdrawn pre-standard X25519Kyber768Draft00 is accepted"
        return (_finding("WEB-TLS-PQC-KEX-MISSING", target, f"{evidence} [{pqc.ip}]"),)
    if pqc.preferred_group is not None and pqc.preferred_group != pqc.pq_group:
        return (
            _finding(
                "WEB-TLS-PQC-KEX-NOT-PREFERRED",
                target,
                f"Server accepts {pqc.pq_group} but selects {pqc.preferred_group} "
                f"when both are offered [{pqc.ip}]",
            ),
        )
    return ()


PQC_RULES = ("WEB-TLS-PQC-KEX-MISSING", "WEB-TLS-PQC-KEX-NOT-PREFERRED")


def _pqc_state(rule_id: str, pqc: PqcObservation | None, fired: bool) -> str:
    if pqc is None or pqc.status is PqcStatus.INCONCLUSIVE:
        return "failed"
    if fired:
        return "executed-positive"
    if (
        rule_id == "WEB-TLS-PQC-KEX-NOT-PREFERRED"
        and pqc.status in {PqcStatus.PQ_PREFERRED, PqcStatus.PQ_SUPPORTED}
        and pqc.preferred_group is None
    ):
        return "failed"
    return "executed-negative"


def pqc_executions(
    target: NormalizedTarget, pqc: PqcObservation | None, findings: tuple[Finding, ...]
) -> tuple[CheckExecution, ...]:
    """Per-rule states, so an inconclusive probe can never resolve a finding by absence."""
    executions = []
    for rule_id in PQC_RULES:
        matched = [item for item in findings if item.rule_id == rule_id]
        state = (
            "unsupported" if target.scheme != "https" else _pqc_state(rule_id, pqc, bool(matched))
        )
        executions.append(
            CheckExecution(
                rule_id,
                target.url,
                state,
                tuple(identifier for item in matched for identifier in item.evidence_ids),
                (pqc.reason if pqc is not None else "TLS analysis failed")
                if state == "failed"
                else "",
            )
        )
    return tuple(executions)


def _trace_summary(trace: Any) -> str | None:
    if trace is None:
        return None
    summary = "".join(trace.format_exception_only()).strip()
    return summary or None


def _connectivity_error(result: Any) -> str:
    detail = _trace_summary(result.connectivity_error_trace)
    if detail is None:
        return "TLS connectivity failed"
    return f"TLS connectivity failed: {detail}"


class TlsScanner:
    """Run a bounded SSLyze scan against an already policy-approved IP."""

    def __init__(
        self, config: ScannerConfig | None = None, *, traffic: TrafficController | None = None
    ) -> None:
        self.traffic = traffic
        self.config = config if config is not None else ScannerConfig()

    def scan(self, target: NormalizedTarget) -> tuple[TlsEvidence, tuple[Finding, ...]]:
        if target.scheme != "https":
            return TlsEvidence(True), ()
        addresses = resolve_allowed(target, AddressPolicy.from_config(self.config))
        connector = pinned_connector(target, self.config, self.traffic)
        pqc = self._probe_pqc(target, addresses[0], connector)
        location = ServerNetworkLocation(
            hostname=target.host,
            port=target.port or 443,
            ip_address=addresses[0],
        )
        network = ServerNetworkConfiguration(
            tls_server_name_indication=target.host,
            http_user_agent="secman-web-check/0.1",
            network_timeout=max(1, math.ceil(self.config.connect_timeout_seconds)),
            network_max_retries=3,
        )
        with (
            tls_connections(target, self.config, self.traffic, connector),
            warnings.catch_warnings(),
        ):
            warnings.filterwarnings(
                "ignore",
                message="Parsed a serial number which wasn't positive.*",
                category=Warning,
            )
            scanner = Scanner(
                per_server_concurrent_connections_limit=1, concurrent_server_scans_limit=1
            )
            scanner.queue_scans(
                [
                    ServerScanRequest(
                        location,
                        network_configuration=network,
                        scan_commands=_INVENTORY_COMMANDS
                        | (_VULNERABILITY_COMMANDS if self.config.tls_vulnerabilities else set()),
                    )
                ]
            )
            result = next(scanner.get_results())
        if result.scan_result is None:
            return (
                TlsEvidence(False, (_connectivity_error(result),), pqc),
                pqc_findings(target, pqc),
            )
        evidence, findings = self._translate(target, result.scan_result, pqc)
        return evidence, findings + pqc_findings(target, pqc)

    def probe_readiness(self, target: NormalizedTarget) -> PqcObservation:
        """Run only the post-quantum key-exchange probe, without the SSLyze inventory."""
        addresses = resolve_allowed(target, AddressPolicy.from_config(self.config))
        connector = pinned_connector(target, self.config, self.traffic)
        pqc = self._probe_pqc(target, addresses[0], connector)
        if pqc.status is PqcStatus.INCONCLUSIVE:
            return pqc
        return self._with_certificate(target, pqc, connector)

    def _with_certificate(
        self, target: NormalizedTarget, pqc: PqcObservation, connector: PinnedConnector
    ) -> PqcObservation:
        try:
            ipaddress.ip_address(target.host.strip("[]"))
            server_name = None
        except ValueError:
            server_name = target.host
        try:
            sock = connector(
                target.host, pqc.ip, target.port or 443, self.config.connect_timeout_seconds
            )
            try:
                encoded = _peer_certificate(sock, server_name)
            finally:
                sock.close()
            if not encoded:
                return pqc
            key, signature = _certificate_profile(x509.load_der_x509_certificate(encoded))
        except (OSError, ValueError):  # ssl errors are OSError; the readiness verdict stands
            return pqc
        return replace(pqc, certificate_key=key, certificate_signature=signature)

    def _probe_pqc(
        self, target: NormalizedTarget, ip: str, connector: PinnedConnector
    ) -> PqcObservation:
        try:
            ipaddress.ip_address(target.host.strip("[]"))
            server_name = None  # SNI never carries an IP literal (RFC 6066)
        except ValueError:
            server_name = target.host
        port = target.port or 443
        timeout = self.config.connect_timeout_seconds
        return probe_pqc(lambda: connector(target.host, ip, port, timeout), server_name, ip)

    def _translate(
        self, target: NormalizedTarget, attempts: Any, pqc: PqcObservation | None = None
    ) -> tuple[TlsEvidence, tuple[Finding, ...]]:
        errors: list[str] = []
        findings: list[Finding] = []
        results: dict[str, Any | None] = {}

        def completed(name: str) -> Any | None:
            if not self.config.tls_vulnerabilities and name in {
                "openssl_ccs_injection",
                "tls_fallback_scsv",
                "heartbleed",
                "robot",
                "session_renegotiation",
            }:
                return None
            if name in results:
                return results[name]
            attempt = getattr(attempts, name)
            if (
                attempt.status is not ScanCommandAttemptStatusEnum.COMPLETED
                or attempt.result is None
            ):
                reason = getattr(attempt, "error_reason", None)
                detail = _trace_summary(getattr(attempt, "error_trace", None)) or (
                    reason.name.lower().replace("_", " ") if reason is not None else None
                )
                message = f"TLS capability {name} was incomplete"
                if detail:
                    message = f"{message}: {detail}"
                errors.append(message)
                results[name] = None
                return None
            results[name] = attempt.result
            return results[name]

        protocols = (
            ("ssl_2_0_cipher_suites", "WEB-TLS-PROTOCOL-SSL-2", "SSL 2.0 accepted"),
            ("ssl_3_0_cipher_suites", "WEB-TLS-PROTOCOL-SSL-3", "SSL 3.0 accepted"),
            ("tls_1_0_cipher_suites", "WEB-TLS-PROTOCOL-1-0", "TLS 1.0 accepted"),
            ("tls_1_1_cipher_suites", "WEB-TLS-PROTOCOL-1-1", "TLS 1.1 accepted"),
        )
        for name, rule_id, evidence in protocols:
            value = completed(name)
            if value is not None and value.accepted_cipher_suites:
                findings.append(_finding(rule_id, target, evidence))

        for name in ("tls_1_0_cipher_suites", "tls_1_1_cipher_suites", "tls_1_2_cipher_suites"):
            value = completed(name)
            if value is None:
                continue
            weak = any(
                any(
                    marker in accepted.cipher_suite.name.upper()
                    for marker in ("RC4", "3DES", "DES", "NULL", "EXPORT")
                )
                for accepted in value.accepted_cipher_suites
            )
            if weak:
                findings.append(_finding("WEB-TLS-WEAK-CIPHER", target, "Weak cipher accepted"))
                break

        certificate = completed("certificate_info")
        if certificate is not None and certificate.certificate_deployments:
            deployment = certificate.certificate_deployments[0]
            trusted = any(
                item.verified_certificate_chain for item in deployment.path_validation_results
            )
            if not trusted:
                findings.append(
                    _finding(
                        "WEB-TLS-CERTIFICATE-UNTRUSTED",
                        target,
                        "No trust store validated chain and name",
                    )
                )
            if deployment.verified_chain_has_sha1_signature:
                findings.append(
                    _finding("WEB-TLS-CERTIFICATE-SHA1", target, "SHA-1 chain signature")
                )
            if deployment.received_certificate_chain:
                leaf = deployment.received_certificate_chain[0]
                if pqc is not None:
                    key_label, signature = _certificate_profile(leaf)
                    pqc = replace(pqc, certificate_key=key_label, certificate_signature=signature)
                expires = leaf.not_valid_after_utc
                now = datetime.now(UTC)
                if expires <= now:
                    findings.append(
                        _finding("WEB-TLS-CERTIFICATE-EXPIRED", target, "Leaf certificate expired")
                    )
                elif expires <= now + timedelta(days=30):
                    findings.append(
                        _finding(
                            "WEB-TLS-CERTIFICATE-EXPIRING",
                            target,
                            "Leaf certificate expires within 30 days",
                        )
                    )
                public_key = leaf.public_key()
                key_size = getattr(public_key, "key_size", 0)
                key_name = type(public_key).__name__.lower()
                if ("rsa" in key_name and key_size < 2048) or (
                    "elliptic" in key_name and key_size < 224
                ):
                    findings.append(
                        _finding(
                            "WEB-TLS-CERTIFICATE-WEAK-KEY", target, "Undersized certificate key"
                        )
                    )

        simple_checks = (
            (
                "tls_compression",
                "supports_compression",
                True,
                "WEB-TLS-COMPRESSION",
                "TLS compression accepted",
            ),
            (
                "tls_fallback_scsv",
                "supports_fallback_scsv",
                False,
                "WEB-TLS-FALLBACK-SCSV-MISSING",
                "Fallback SCSV unsupported",
            ),
            (
                "heartbleed",
                "is_vulnerable_to_heartbleed",
                True,
                "WEB-TLS-HEARTBLEED",
                "Heartbleed probe vulnerable",
            ),
            (
                "openssl_ccs_injection",
                "is_vulnerable_to_ccs_injection",
                True,
                "WEB-TLS-CCS-INJECTION",
                "CCS injection probe vulnerable",
            ),
        )
        for attempt_name, attribute, expected, rule_id, evidence in simple_checks:
            value = completed(attempt_name)
            if value is not None and getattr(value, attribute) is expected:
                findings.append(_finding(rule_id, target, evidence))

        renegotiation = completed("session_renegotiation")
        if renegotiation is not None:
            if not renegotiation.supports_secure_renegotiation:
                findings.append(
                    _finding(
                        "WEB-TLS-INSECURE-RENEGOTIATION", target, "Secure renegotiation unsupported"
                    )
                )
            if renegotiation.is_vulnerable_to_client_renegotiation_dos:
                findings.append(
                    _finding(
                        "WEB-TLS-CLIENT-RENEGOTIATION-DOS",
                        target,
                        "Client renegotiation DoS probe vulnerable",
                    )
                )

        robot = completed("robot")
        if robot is not None and robot.robot_result.name.startswith("VULNERABLE"):
            findings.append(_finding("WEB-TLS-ROBOT", target, "ROBOT oracle detected"))

        unique = {finding.external_id: finding for finding in findings}
        return TlsEvidence(not errors, tuple(errors), pqc), tuple(unique.values())


__all__ = ["PQC_RULES", "TlsEvidence", "TlsScanner", "pqc_executions", "pqc_findings"]
