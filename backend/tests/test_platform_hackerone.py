"""The HackerOne client against saved Hacker API answers (requirement S3, docs/platform.md).

No test calls HackerOne: every request goes to a transport that answers from
tests/platform_fixture/hackerone and records what it was sent.
"""

import base64
import json
from pathlib import Path

import pytest

from app.platform.hackerone import (
    HACKERONE_API,
    Credentials,
    HackerOneClient,
    HackerOneError,
    Request,
    Response,
    check_handle,
)

FIXTURE = Path(__file__).parent / "platform_fixture" / "hackerone"
PAGE_1 = (FIXTURE / "structured_scopes_page_1.json").read_bytes()
PAGE_2 = (FIXTURE / "structured_scopes_page_2.json").read_bytes()
FIRST_URL = (
    "https://api.hackerone.com/v1/hackers/programs/example-org/structured_scopes?page%5Bsize%5D=100"
)
SECOND_URL = json.loads(PAGE_1)["links"]["next"]
CREDENTIALS = Credentials("sieve-researcher", "h1-secret-token-123")


class Saved:
    """A transport that answers each URL from a dictionary and records every request."""

    def __init__(self, answers: dict[str, Response]):
        self.answers = answers
        self.sent: list[Request] = []

    def __call__(self, request: Request) -> Response:
        self.sent.append(request)
        return self.answers.get(request.url, Response(404, b'{"errors": []}'))


def saved_program() -> Saved:
    return Saved({FIRST_URL: Response(200, PAGE_1), SECOND_URL: Response(200, PAGE_2)})


def test_both_pages_of_the_structured_scopes_are_read():
    transport = saved_program()
    assets = HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")

    assert [request.url for request in transport.sent] == [FIRST_URL, SECOND_URL]
    assert [asset.remote_id for asset in assets] == [str(n) for n in range(1001, 1009)]
    shop = assets[0]
    assert shop.asset_type == "SOURCE_CODE"
    assert shop.identifier == "https://github.com/example-org/shop"
    assert shop.in_scope and shop.eligible_for_bounty and shop.max_severity == "critical"
    assert shop.instruction.startswith("The web shop's back end.")
    assert [asset.in_scope for asset in assets] == [True] * 4 + [False] * 4


def test_every_request_has_the_basic_authentication_header_and_asks_for_json():
    transport = saved_program()
    HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")

    expected = "Basic " + base64.b64encode(b"sieve-researcher:h1-secret-token-123").decode()
    for request in transport.sent:
        assert request.method == "GET" and request.body is None
        assert request.headers == {"Authorization": expected, "Accept": "application/json"}
        assert request.url.startswith(HACKERONE_API + "/")


def test_a_refused_token_is_reported_without_the_token():
    transport = Saved({FIRST_URL: Response(401, b'{"errors": [{"status": 401}]}')})

    with pytest.raises(HackerOneError) as raised:
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")

    assert "HACKERONE_API_TOKEN" in str(raised.value)
    assert "h1-secret-token-123" not in str(raised.value)


def test_a_program_the_api_name_cannot_read_is_named():
    with pytest.raises(HackerOneError, match="no program example-org"):
        HackerOneClient(CREDENTIALS, transport=Saved({})).structured_scopes("example-org")


def test_a_next_page_on_another_host_gets_no_token():
    page = json.loads(PAGE_1)
    page["links"]["next"] = "https://evil.example.net/structured_scopes?page=2"
    transport = Saved({FIRST_URL: Response(200, json.dumps(page).encode())})

    with pytest.raises(HackerOneError, match="another host"):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")

    assert [request.url for request in transport.sent] == [FIRST_URL]


@pytest.mark.parametrize(
    "body",
    [b"not json", b"[]", b'{"links": {}}', b'{"data": [{"id": "1"}]}', b'{"data": [{}]}'],
)
def test_an_answer_that_is_not_a_list_of_scopes_is_refused(body):
    transport = Saved({FIRST_URL: Response(200, body)})
    with pytest.raises(HackerOneError):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")


@pytest.mark.parametrize(
    "handle", ["Example-Org", "example org", "../programs", "example-org/x", "", "a" * 101]
)
def test_a_handle_that_is_not_a_program_handle_is_refused_before_any_request(handle):
    transport = saved_program()
    with pytest.raises(ValueError, match="not a HackerOne program handle"):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes(handle)
    assert transport.sent == []


def test_handles_with_digits_hyphens_and_underscores_are_accepted():
    assert check_handle("example_org-2") == "example_org-2"


def test_the_credentials_come_from_the_environment_and_never_print_the_token():
    credentials = Credentials.from_env(
        {"HACKERONE_API_USERNAME": "sieve-researcher", "HACKERONE_API_TOKEN": "h1-secret"}
    )
    assert credentials == Credentials("sieve-researcher", "h1-secret")
    assert "h1-secret" not in repr(credentials)


def test_missing_credentials_name_the_variables():
    with pytest.raises(HackerOneError, match="set HACKERONE_API_TOKEN in .env"):
        Credentials.from_env({"HACKERONE_API_USERNAME": "sieve-researcher"})
    with pytest.raises(HackerOneError, match="HACKERONE_API_USERNAME and HACKERONE_API_TOKEN"):
        Credentials.from_env({})


def test_links_that_are_not_an_object_end_the_import_with_an_error():
    page = json.loads(PAGE_1)
    page["links"] = ["https://api.hackerone.com/v1/next"]
    transport = Saved({FIRST_URL: Response(200, json.dumps(page).encode())})

    with pytest.raises(HackerOneError, match="links that aren't an object"):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("asset_identifier", "https://github.com/example-org/shop\x1b[2J"),
        ("asset_identifier", "https://github.com/example-org/shop\nin scope  SOURCE_CODE  x"),
        ("asset_type", "SOURCE_CODE\r"),
        ("asset_identifier", "https://github.com/example-org/\u202eshop"),
    ],
)
def test_a_scope_with_a_control_character_is_refused(field, value):
    page = json.loads(PAGE_2)
    page["data"][0]["attributes"][field] = value
    transport = Saved({FIRST_URL: Response(200, json.dumps(page).encode())})

    with pytest.raises(HackerOneError, match="control character"):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")


def test_an_id_with_a_control_character_is_refused():
    page = json.loads(PAGE_2)
    page["data"][0]["id"] = "1005\x1b]0;x\x07"
    transport = Saved({FIRST_URL: Response(200, json.dumps(page).encode())})

    with pytest.raises(HackerOneError, match="ID has a control character"):
        HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")


def test_the_repr_of_a_request_leaves_out_the_authorization_header():
    transport = saved_program()
    HackerOneClient(CREDENTIALS, transport=transport).structured_scopes("example-org")

    text = repr(transport.sent[0])
    assert transport.sent[0].headers["Authorization"].split()[1] not in text
    assert "Authorization" not in text and FIRST_URL in text
