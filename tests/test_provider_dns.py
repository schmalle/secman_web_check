"""Provider DNS runs in a killable worker and never returns resolver error details."""

from time import monotonic

import pytest

from secman_web_check import provider_dns
from secman_web_check.targets import AddressPolicy, normalize_target


class Connection:
    def __init__(self):
        self.sent = []
        self.closed = False

    def send(self, value):
        self.sent.append(value)

    def close(self):
        self.closed = True


def test_worker_sends_the_answer_and_closes(monkeypatch):
    monkeypatch.setattr(provider_dns, "_resolve", lambda target, policy: ("93.184.216.34",))
    connection = Connection()
    provider_dns._worker(connection, normalize_target("https://example.com/"), AddressPolicy())
    assert connection.sent == [("93.184.216.34",)] and connection.closed


def test_worker_hides_resolver_errors(monkeypatch):
    def fail(target, policy):
        raise RuntimeError("resolver detail that must not leak")

    monkeypatch.setattr(provider_dns, "_resolve", fail)
    connection = Connection()
    provider_dns._worker(connection, normalize_target("https://example.com/"), AddressPolicy())
    assert connection.sent == [None] and connection.closed


def test_public_literal_address_resolves_in_the_worker():
    # A literal address needs no DNS server, so this runs offline.
    target = normalize_target("https://8.8.8.8/")
    assert provider_dns.resolve_allowed(target, AddressPolicy(), monotonic() + 30) == ("8.8.8.8",)


def test_denied_address_fails_without_detail():
    target = normalize_target("https://127.0.0.1/")
    with pytest.raises(ValueError, match="^provider DNS failed or timed out$"):
        provider_dns.resolve_allowed(target, AddressPolicy(), monotonic() + 30)


def test_expired_deadline_kills_the_worker():
    target = normalize_target("https://8.8.8.8/")
    with pytest.raises(ValueError, match="timed out"):
        provider_dns.resolve_allowed(target, AddressPolicy(), monotonic() - 1)
