import csv
import json
import socket
import struct
from dataclasses import replace

import pytest

from secman_web_check import pqc
from secman_web_check.models import PqcObservation, PqcStatus, Severity
from secman_web_check.pqc import (
    CLASSICAL_GROUPS,
    HYBRID_GROUPS,
    SECP256R1,
    X25519,
    X25519KYBER768_DRAFT,
    X25519MLKEM768,
    ProbeResult,
    build_client_hello,
    probe_pqc,
    read_first_message,
    run_probe,
)
from secman_web_check.reports import write_csv, write_json
from secman_web_check.targets import normalize_target
from secman_web_check.tls import pqc_executions, pqc_findings

HRR_RANDOM = pqc._HRR_RANDOM  # type: ignore[reportPrivateUsage]


def extensions_of(hello: bytes) -> dict[int, bytes]:
    body = hello[9:]
    offset = 2 + 32
    offset += 1 + body[offset]
    offset += 2 + struct.unpack_from("!H", body, offset)[0]
    offset += 1 + body[offset]
    end = offset + 2 + struct.unpack_from("!H", body, offset)[0]
    offset += 2
    found = {}
    while offset < end:
        kind, length = struct.unpack_from("!HH", body, offset)
        found[kind] = body[offset + 4 : offset + 4 + length]
        offset += 4 + length
    assert offset == end == len(body)
    return found


def server_hello(*, version=0x0304, group=None, retry=True, extensions=None) -> bytes:
    ext = b""
    if version == 0x0304:
        ext += struct.pack("!HHH", 43, 2, 0x0304)
    if group is not None:
        ext += struct.pack("!HHH", 51, 2, group)
    ext += extensions or b""
    body = (
        b"\x03\x03"
        + (HRR_RANDOM if retry else b"\x11" * 32)
        + b"\x00"
        + b"\x13\x01\x00"
        + struct.pack("!H", len(ext))
        + ext
    )
    message = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(message)) + message


class Chunks:
    def __init__(self, *chunks: bytes) -> None:
        self.chunks = list(chunks)

    def recv(self, _size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""


def test_client_hello_offers_exactly_the_requested_groups_without_key_shares():
    hello = build_client_hello("www.example.com", HYBRID_GROUPS)
    assert hello[:3] == b"\x16\x03\x01" and hello[5] == 1
    assert struct.unpack_from("!H", hello, 3)[0] == len(hello) - 5
    extensions = extensions_of(hello)
    assert b"www.example.com" in extensions[0]
    groups = extensions[10]
    assert struct.unpack(f"!{len(groups) // 2}H", groups)[1:] == HYBRID_GROUPS
    assert extensions[51] == b"\x00\x00"  # empty key_share forces a HelloRetryRequest
    assert extensions[43] == b"\x04\x03\x04\x03\x03"


def test_client_hello_omits_sni_for_ip_literals():
    assert 0 not in extensions_of(build_client_hello(None, CLASSICAL_GROUPS))


@pytest.mark.parametrize(
    ("chunks", "expected"),
    [
        ((server_hello(group=X25519MLKEM768),), ProbeResult("group", X25519MLKEM768, 0x0304, "hello-retry-request")),
        ((server_hello(version=0x0303),), ProbeResult("legacy", None, 0x0303, "negotiated 0x0303")),
        ((b"\x15\x03\x03\x00\x02\x02\x28",), ProbeResult("alert", detail="handshake_failure")),
        ((b"\x15\x03\x03\x00\x02\x01\x00",), ProbeResult("alert", detail="close_notify")),
        ((b"",), ProbeResult("closed", detail="closed-after-hello")),
        ((b"HTTP/1.1 400 Bad Request\r\n\r\n",), ProbeResult("error", detail="non-TLS response")),
        ((b"\x16\x03\x03\x00\x40\x02",), ProbeResult("error", detail="connection closed mid-record")),
        ((server_hello(group=None),), ProbeResult("error", detail="TLS 1.3 ServerHello without key_share")),
    ],
)  # fmt: skip
def test_first_server_message_is_classified(chunks, expected):
    assert read_first_message(Chunks(*chunks)) == expected  # type: ignore[arg-type]


def test_server_hello_split_across_reads_and_records_is_reassembled():
    record = server_hello(group=SECP256R1)
    message = record[5:]
    split = (
        b"\x16\x03\x03" + struct.pack("!H", 10) + message[:10]
        + b"\x16\x03\x03" + struct.pack("!H", len(message) - 10) + message[10:]
    )  # fmt: skip
    result = read_first_message(Chunks(split[:3], split[3:17], split[17:]))  # type: ignore[arg-type]
    assert result.kind == "group" and result.group == SECP256R1


def test_reset_after_the_hello_is_reported_as_reset():
    class Resetting:
        def sendall(self, _data: bytes) -> None:
            pass

        def recv(self, _size: int) -> bytes:
            raise ConnectionResetError(54, "Connection reset by peer")

        def close(self) -> None:
            pass

    result = run_probe(Resetting, "h", HYBRID_GROUPS)  # type: ignore[arg-type]
    assert result == ProbeResult("reset", detail="reset-after-hello")


def scripted(monkeypatch, *results: ProbeResult) -> list[tuple[int, ...]]:
    offered: list[tuple[int, ...]] = []
    queue = list(results)

    def fake(_open, _host, groups):
        offered.append(groups)
        return queue.pop(0)

    monkeypatch.setattr("secman_web_check.pqc.run_probe", fake)
    return offered


def group(value: int) -> ProbeResult:
    return ProbeResult("group", value, 0x0304)


def test_hybrid_group_preferred(monkeypatch):
    offered = scripted(monkeypatch, group(X25519), group(X25519MLKEM768), group(X25519MLKEM768))
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.PQ_PREFERRED
    assert observation.pq_group == observation.preferred_group == "X25519MLKEM768"
    assert offered == [CLASSICAL_GROUPS, HYBRID_GROUPS, (X25519MLKEM768, *CLASSICAL_GROUPS)]


def test_hybrid_group_accepted_but_classical_preferred(monkeypatch):
    scripted(monkeypatch, group(X25519), group(X25519MLKEM768), group(X25519))
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.PQ_SUPPORTED
    assert observation.preferred_group == "x25519"


def test_failed_preference_probe_leaves_preference_unknown(monkeypatch):
    scripted(
        monkeypatch, group(X25519), group(X25519MLKEM768), ProbeResult("error", detail="timeout")
    )
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.PQ_SUPPORTED and observation.preferred_group is None
    assert "timeout" in observation.reason


@pytest.mark.parametrize("rejection", [ProbeResult("alert", detail="handshake_failure"), ProbeResult("closed", detail="closed-after-hello"), ProbeResult("legacy", version=0x0303, detail="negotiated 0x0303")])  # fmt: skip
def test_classical_only_records_rejection_and_draft_kyber(monkeypatch, rejection):
    offered = scripted(monkeypatch, group(X25519), rejection, group(X25519KYBER768_DRAFT))
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.CLASSICAL_ONLY
    assert observation.draft_kyber is True
    assert rejection.detail in observation.reason
    assert offered[-1] == (X25519KYBER768_DRAFT,)


def test_repeated_reset_after_good_baseline_is_a_rejection(monkeypatch):
    reset = ProbeResult("reset", detail="reset-after-hello")
    offered = scripted(monkeypatch, group(X25519), reset, reset, reset)
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.CLASSICAL_ONLY
    assert "reset-after-hello" in observation.reason and observation.draft_kyber is False
    assert offered == [CLASSICAL_GROUPS, HYBRID_GROUPS, HYBRID_GROUPS, (X25519KYBER768_DRAFT,)]


def test_single_reset_is_retried(monkeypatch):
    reset = ProbeResult("reset", detail="reset-after-hello")
    scripted(monkeypatch, group(X25519), reset, group(X25519MLKEM768), group(X25519MLKEM768))
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.PQ_PREFERRED


def test_server_without_tls13_is_conclusive_after_one_handshake(monkeypatch):
    offered = scripted(
        monkeypatch, ProbeResult("legacy", version=0x0303, detail="negotiated 0x0303")
    )
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.NO_TLS13 and observation.tls13 is False
    assert len(offered) == 1


@pytest.mark.parametrize(
    "results",
    [
        (ProbeResult("alert", detail="handshake_failure"),),  # baseline itself refused
        (ProbeResult("error", detail="timeout"),),
        (ProbeResult("reset", detail="reset-after-hello"),),  # baseline reset proves nothing
        (group(X25519), ProbeResult("error", detail="transport: ConnectionResetError")),
        (group(X25519), group(X25519)),  # server picked a group that was not offered
    ],
)
def test_unproven_outcomes_are_inconclusive(monkeypatch, results):
    scripted(monkeypatch, *results)
    observation = probe_pqc(lambda: None, "h", "192.0.2.1")  # type: ignore[arg-type,return-value]
    assert observation.status is PqcStatus.INCONCLUSIVE


TARGET = normalize_target("https://example.com")


def states(observation, target=TARGET):
    findings = pqc_findings(target, observation)
    return {item.check_id: item.state for item in pqc_executions(target, observation, findings)}


def test_findings_and_execution_states_follow_the_observation():
    missing = PqcObservation(PqcStatus.CLASSICAL_ONLY, "192.0.2.1", True, reason="rejected")
    (finding,) = pqc_findings(TARGET, missing)
    assert (finding.rule_id, finding.severity) == ("WEB-TLS-PQC-KEX-MISSING", Severity.LOW)
    assert states(missing) == {
        "WEB-TLS-PQC-KEX-MISSING": "executed-positive",
        "WEB-TLS-PQC-KEX-NOT-PREFERRED": "executed-negative",
    }
    ready = PqcObservation(
        PqcStatus.PQ_PREFERRED, "192.0.2.1", True, "X25519MLKEM768", "X25519MLKEM768"
    )
    assert pqc_findings(TARGET, ready) == ()
    assert set(states(ready).values()) == {"executed-negative"}
    classical = replace(ready, status=PqcStatus.PQ_SUPPORTED, preferred_group="x25519")
    assert [item.rule_id for item in pqc_findings(TARGET, classical)] == [
        "WEB-TLS-PQC-KEX-NOT-PREFERRED"
    ]
    assert states(classical)["WEB-TLS-PQC-KEX-NOT-PREFERRED"] == "executed-positive"


def test_inconclusive_evidence_never_resolves_a_rule():
    unknown = PqcObservation(PqcStatus.INCONCLUSIVE, "192.0.2.1", reason="timeout")
    assert pqc_findings(TARGET, unknown) == ()
    assert set(states(unknown).values()) == {"failed"}
    assert set(states(None).values()) == {"failed"}
    no_preference = PqcObservation(PqcStatus.PQ_SUPPORTED, "192.0.2.1", True, "X25519MLKEM768")
    assert states(no_preference)["WEB-TLS-PQC-KEX-NOT-PREFERRED"] == "failed"
    assert set(states(None, normalize_target("http://example.com")).values()) == {"unsupported"}


def test_reports_carry_the_readiness_inventory(tmp_path):
    from test_reports import sample_run

    run = sample_run()
    observation = PqcObservation(
        PqcStatus.CLASSICAL_ONLY, "192.0.2.1", True, preferred_group="x25519",
        certificate_key="RSA-2048", certificate_signature="sha256WithRSAEncryption",
    )  # fmt: skip
    run = replace(run, targets=(replace(run.targets[0], pqc=observation),))
    document = json.loads(write_json(run, tmp_path / "r.json").read_text())
    pq = document["targets"][0]["postQuantumTls"]
    assert pq["status"] == "CLASSICAL_ONLY" and pq["certificateQuantumVulnerable"] is True
    rows = list(csv.DictReader(write_csv(run, tmp_path / "r.csv").open()))
    assert rows[0]["post_quantum_tls"].startswith("Not ready · TLS 1.3 classical")
    assert "RSA-2048 (quantum-vulnerable)" in rows[0]["post_quantum_tls"]


def tls_server(context):
    """Serve one-shot TLS handshakes on loopback; return (port, stop)."""
    import threading

    listener = socket.create_server(("127.0.0.1", 0))
    listener.settimeout(0.2)
    stopped = threading.Event()

    def serve():
        while not stopped.is_set():
            try:
                connection, _ = listener.accept()
            except TimeoutError:
                continue
            connection.settimeout(2)
            try:
                with context.wrap_socket(connection, server_side=True):
                    pass
            except OSError:
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()

    def stop():
        stopped.set()
        thread.join(timeout=2)
        listener.close()

    return listener.getsockname()[1], stop


@pytest.fixture
def server_context(tmp_path):
    import datetime
    import ssl

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.example")])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder().subject_name(name).issuer_name(name)
        .public_key(key.public_key()).serial_number(1)
        .not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    (tmp_path / "k.pem").write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    (tmp_path / "c.pem").write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    return context


@pytest.mark.parametrize(
    ("maximum", "expected"),
    [("TLSv1_3", PqcStatus.CLASSICAL_ONLY), ("TLSv1_2", PqcStatus.NO_TLS13)],
)
def test_real_handshakes_against_owned_openssl_fixture(server_context, maximum, expected):
    """The linked OpenSSL 3.0 speaks TLS 1.3 but no ML-KEM: a real classical-only server."""
    import ssl

    server_context.maximum_version = getattr(ssl.TLSVersion, maximum)
    port, stop = tls_server(server_context)
    try:
        observation = probe_pqc(
            lambda: socket.create_connection(("127.0.0.1", port), timeout=2),
            "fixture.example",
            "127.0.0.1",
        )
    finally:
        stop()
    assert observation.status is expected, observation.reason
