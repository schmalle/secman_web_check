import httpx
import pytest

from secman_web_check.secman import (
    AmbiguousSubject,
    IntegrationClient,
    IntegrationSubject,
    SecmanIntegrationError,
    match_subject,
    targets_from_subjects,
    validate_base_url,
)


def test_secman_subjects_are_directly_bound_to_loaded_targets() -> None:
    subjects = [
        IntegrationSubject(4, 1, 9, "example.com", "https://example.com/app"),
        IntegrationSubject(5, 1, 10, "missing-uri", None),
    ]

    targets = targets_from_subjects(subjects)

    assert len(targets) == 1
    assert targets[0].secman_subject_id == 4
    assert targets[0].secman_asset_id == 9


def test_match_subject_accepts_canonical_uri_or_host() -> None:
    uri = IntegrationSubject(1, 4, 8, "other", "https://example.com/")
    host = IntegrationSubject(2, 4, 9, "example.com", None)

    assert match_subject([uri], "https://example.com/") == uri
    assert match_subject([host], "https://example.com/path") == host


def test_match_subject_rejects_ambiguous_hostname() -> None:
    subjects = [
        IntegrationSubject(1, 4, 8, "example.com", "https://example.com/a"),
        IntegrationSubject(2, 4, 9, "example.com", "https://example.com/b"),
    ]
    with pytest.raises(AmbiguousSubject):
        match_subject(subjects, "https://example.com/")


def test_match_subject_uses_aws_account_before_uri_or_hostname() -> None:
    first = IntegrationSubject(1, 4, 8, "example.com", "https://example.com/", "111122223333")
    second = IntegrationSubject(2, 4, 9, "example.com", "https://example.com/", "444455556666")

    assert (
        match_subject(
            [first, second],
            "https://example.com/",
            aws_account_number="444455556666",
        )
        == second
    )
    assert (
        match_subject(
            [first, second],
            "https://example.com/",
            aws_account_number="999900001111",
        )
        is None
    )


def test_client_uses_bearer_auth_without_following_redirects() -> None:
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.method == "GET":
            return httpx.Response(
                200,
                json={
                    "content": [
                        {
                            "id": 2,
                            "scannerId": 1,
                            "assetId": 3,
                            "name": "example.com",
                            "uri": "https://example.com/",
                            "cloudAccountId": "111122223333",
                        }
                    ],
                    "totalPages": 1,
                },
            )
        return httpx.Response(201, json={"id": 7, "replayed": False})

    client = IntegrationClient("https://secman.example", "secret-token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example",
        headers={"Authorization": "Bearer secret-token"},
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    with client:
        subjects = client.list_subjects(1)
        response = client.submit_run({"scannerId": 1})

    assert subjects[0].name == "example.com"
    assert subjects[0].cloud_account_id == "111122223333"
    assert response["id"] == 7
    assert all(request.headers["Authorization"] == "Bearer secret-token" for request in requests)
    assert [(request.method, request.url.path) for request in requests] == [
        ("GET", "/api/integrations/v1/scanners/1/subjects"),
        ("POST", "/api/integrations/v1/runs"),
    ]


def test_client_errors_do_not_include_response_bodies_or_credentials() -> None:
    sensitive = "internal-error-detail"

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text=sensitive)

    client = IntegrationClient("https://secman.example", "secret-token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example",
        headers={"Authorization": "Bearer secret-token"},
        transport=httpx.MockTransport(handler),
        follow_redirects=False,
    )
    with client:
        with pytest.raises(SecmanIntegrationError) as discovery:
            client.list_subjects(1)
        with pytest.raises(SecmanIntegrationError) as submission:
            client.submit_run({"scannerId": 1})

    for error in (discovery.value, submission.value):
        assert sensitive not in str(error)
        assert "secret-token" not in str(error)


def test_base_url_rejects_non_https_and_credentials() -> None:
    for value in ("http://secman.example", "https://user:pass@secman.example"):
        try:
            validate_base_url(value)
        except SecmanIntegrationError:
            pass
        else:
            raise AssertionError(f"accepted unsafe SecMan URL: {value}")


def test_subject_listing_is_cached_only_when_requested() -> None:
    calls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        return httpx.Response(
            200,
            json={
                "content": [{"id": 2, "scannerId": 1, "assetId": 3, "name": "a", "uri": None}],
                "totalPages": 1,
            },
        )

    client = IntegrationClient("https://secman.example", "token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example", transport=httpx.MockTransport(handler)
    )
    with client:
        first = client.list_subjects(1, use_cache=True)
        second = client.list_subjects(1, use_cache=True)
        client.list_subjects(1)
        client.list_subjects(2, use_cache=True)

    assert first == second
    assert len(calls) == 3


def _login_client(handler) -> IntegrationClient:
    client = IntegrationClient.__new__(IntegrationClient)
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example", transport=httpx.MockTransport(handler)
    )
    client._subject_cache = {}
    client._credentials = ("svc", "fake-password")
    return client


def test_expired_session_logs_in_once_and_resends_the_same_body() -> None:
    seen: list[tuple[str, bytes]] = []
    state = {"posts": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append((request.url.path, request.content))
        if request.url.path == "/api/auth/login":
            return httpx.Response(200, headers={"set-cookie": "secman_auth=jwt; Path=/"})
        state["posts"] += 1
        return httpx.Response(401) if state["posts"] == 1 else httpx.Response(200, json={"id": 1})

    with _login_client(handler) as client:
        assert client.submit_run({"scannerId": 1}) == {"id": 1}

    paths = [path for path, _ in seen]
    assert paths == ["/api/integrations/v1/runs", "/api/auth/login", "/api/integrations/v1/runs"]
    assert seen[0][1] == seen[2][1]


def test_second_unauthorized_response_blocks_instead_of_looping() -> None:
    logins = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/auth/login":
            logins.append(1)
            return httpx.Response(200, headers={"set-cookie": "secman_auth=jwt; Path=/"})
        return httpx.Response(401)

    with _login_client(handler) as client:
        with pytest.raises(SecmanIntegrationError) as first:
            client.submit_run({})
        with pytest.raises(SecmanIntegrationError):
            client.submit_run({})

    assert first.value.retryable is False
    assert len(logins) == 1


def test_login_without_session_cookie_is_rejected() -> None:
    with pytest.raises(SecmanIntegrationError, match="no session"):
        _login_client(lambda request: httpx.Response(200))._authenticate()


def test_static_token_never_logs_in_again() -> None:
    paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        paths.append(request.url.path)
        return httpx.Response(401)

    client = IntegrationClient("https://secman.example", "token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example", transport=httpx.MockTransport(handler)
    )
    with client, pytest.raises(SecmanIntegrationError):
        client.submit_run({})
    assert paths == ["/api/integrations/v1/runs"]


def test_capabilities_are_fetched_once_and_absent_on_older_servers() -> None:
    calls: list[int] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(404)

    client = IntegrationClient("https://secman.example", "token")
    client._client = httpx.Client(  # type: ignore[reportPrivateUsage]
        base_url="https://secman.example", transport=httpx.MockTransport(handler)
    )
    with client:
        assert client.capabilities() is None
        assert client.capabilities() is None
    assert calls == [1]
