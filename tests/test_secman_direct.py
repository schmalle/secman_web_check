import httpx
import pytest

from secman_web_check.secman import IntegrationClient, SecmanIntegrationError


def _client(handler) -> IntegrationClient:
    client = IntegrationClient("https://secman.example", "token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example",
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    return client


def test_submit_direct_run_posts_to_direct_endpoint_and_parses_ack() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"runId": 1, "assetId": 34, "assetCreated": True})

    with _client(handler) as client:
        ack = client.submit_direct_run({"mode": "pqc"})

    assert ack["assetCreated"] is True
    assert (seen[0].method, seen[0].url.path) == ("POST", "/api/integrations/v1/direct-runs")


@pytest.mark.parametrize(
    ("status", "retryable"), [(400, False), (403, False), (404, False), (409, False), (503, True)]
)
def test_submit_direct_run_classifies_errors(status: int, retryable: bool) -> None:
    client = _client(lambda _r: httpx.Response(status, text="secret detail"))
    with client, pytest.raises(SecmanIntegrationError) as error:
        client.submit_direct_run({})
    assert error.value.retryable is retryable
    assert "secret" not in str(error.value)


def test_submit_direct_run_rejects_ack_without_run_id() -> None:
    client = _client(lambda _r: httpx.Response(200, json={"ok": True}))
    with client, pytest.raises(SecmanIntegrationError):
        client.submit_direct_run({})
