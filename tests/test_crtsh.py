import httpx
import pytest

from secman_web_check import crtsh


def _client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)


def _rows(*values: str) -> list[dict[str, str]]:
    return [{"name_value": value} for value in values]


def _serve(payload):
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(200, json=payload)

    return _client(handler), requests


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("Example.COM", "example.com"),
        ("  a.b.example.com. ", "a.b.example.com"),
        ("bücher.example", "xn--bcher-kva.example"),
    ],
)
def test_validate_domain_accepts(value: str, expected: str) -> None:
    assert crtsh.validate_domain(value) == expected


@pytest.mark.parametrize(
    "value",
    [
        "",
        "example",
        "https://example.com",
        "example.com/path",
        "example.com:443",
        "*.example.com",
        "192.0.2.1",
        "-bad.example.com",
        "bad-.example.com",
        "a..example.com",
        "exa mple.com",
        "user@example.com",
        ("a" * 64) + ".example.com",
        ".".join(["abcdefghi"] * 30),
    ],
)
def test_validate_domain_rejects(value: str) -> None:
    with pytest.raises(ValueError):
        crtsh.validate_domain(value)


def test_query_parameters_and_filtering_sorting_dedupe() -> None:
    client, requests = _serve(
        _rows(
            "www.example.com\nExample.com\n*.example.com",
            "api.example.com\nwww.example.com",
            "admin@example.com\nevil.com\nnotexample.com\nx.example.com.evil.com",
            "bad name.example.com\n_dmarc.example.com",
        )
    )

    found = crtsh.discover("example.com", client=client, resolver=lambda _n: True)

    assert found.targets == ("api.example.com", "example.com", "www.example.com")
    assert found.found == 3 and not found.truncated
    request = requests[0]
    assert request.url.host == "crt.sh"
    assert dict(request.url.params) == {
        "q": "%.example.com",
        "output": "json",
        "exclude": "expired",
    }


def test_unresolvable_names_are_skipped_and_reported() -> None:
    client, _ = _serve(_rows("a.example.com\nb.example.com"))

    found = crtsh.discover(
        "example.com", client=client, resolver=lambda name: name == "a.example.com"
    )

    assert found.targets == ("a.example.com",)
    assert found.skipped == (crtsh.SkippedName("b.example.com", "unresolvable"),)
    assert found.summary()["skippedUnresolvable"] == 1


def test_resolver_exception_or_timeout_counts_as_unresolvable() -> None:
    client, _ = _serve(_rows("a.example.com"))

    def broken(_name: str) -> bool:
        raise OSError("dns")

    assert crtsh.discover("example.com", client=client, resolver=broken).targets == ()


def test_cap_truncates_after_dns_filter() -> None:
    client, _ = _serve(_rows(*(f"h{i:02d}.example.com" for i in range(10))))

    found = crtsh.discover("example.com", max_targets=3, client=client, resolver=lambda _n: True)

    assert found.targets == ("h00.example.com", "h01.example.com", "h02.example.com")
    assert found.truncated and found.found == 10
    assert found.summary()["kept"] == 3


@pytest.mark.parametrize("cap", [0, 1001])
def test_cap_bounds(cap: int) -> None:
    with pytest.raises(ValueError):
        crtsh.discover("example.com", max_targets=cap, client=_serve([])[0])


def test_non_200_is_an_error() -> None:
    client = _client(lambda _r: httpx.Response(503))
    with pytest.raises(crtsh.CrtshError, match="503"):
        crtsh.discover("example.com", client=client)


def test_redirects_are_not_followed() -> None:
    hits: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        hits.append(request.url.host)
        return httpx.Response(302, headers={"Location": "https://169.254.169.254/"})

    with pytest.raises(crtsh.CrtshError, match="302"):
        crtsh.discover("example.com", client=_client(handler))
    assert hits == ["crt.sh"]


@pytest.mark.parametrize("body", [b"not json", b'{"name_value": "a.example.com"}', b"null"])
def test_invalid_json_or_non_list_is_an_error(body: bytes) -> None:
    client = _client(lambda _r: httpx.Response(200, content=body))
    with pytest.raises(crtsh.CrtshError):
        crtsh.discover("example.com", client=client)


def test_oversized_response_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(crtsh, "_MAX_RESPONSE_BYTES", 10)
    client = _client(lambda _r: httpx.Response(200, content=b"[" + b" " * 100 + b"]"))
    with pytest.raises(crtsh.CrtshError, match="size"):
        crtsh.discover("example.com", client=client)


def test_malformed_entries_are_ignored() -> None:
    client, _ = _serve([1, "x", {"name_value": 5}, {"other": 1}, {"name_value": "ok.example.com"}])
    assert crtsh.discover("example.com", client=client, resolver=lambda _n: True).targets == (
        "ok.example.com",
    )
