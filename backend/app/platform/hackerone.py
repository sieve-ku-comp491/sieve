"""The HackerOne Hacker API: a program's structured scope (requirement S3, docs/platform.md).

Sieve reads one thing from HackerOne: the structured scopes of a program, with
GET /v1/hackers/programs/{handle}/structured_scopes. The researcher's API name and token come
from HACKERONE_API_USERNAME and HACKERONE_API_TOKEN, and leave the machine only as the Basic
authentication header of requests to api.hackerone.com. They are never written to the database,
a log or an error message (docs/data-flow.md).
"""

import base64
import json
import re
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

HACKERONE_API = "https://api.hackerone.com/v1"
USERNAME_VARIABLE = "HACKERONE_API_USERNAME"
TOKEN_VARIABLE = "HACKERONE_API_TOKEN"
# HackerOne program handles: lowercase letters, digits, underscores and hyphens.
HANDLE = re.compile(r"^[a-z0-9_-]{1,100}$")
PAGE_SIZE = 100
# The API gives at most 10,000 structured scopes through page numbers.
MAX_PAGES = 100
TIMEOUT_SECONDS = 30


class HackerOneError(RuntimeError):
    """HackerOne refused a request or answered with something we can't read. The message
    never holds the API token."""


@dataclass(frozen=True)
class Request:
    method: str
    url: str
    # The Authorization header holds the API name and token, so repr() leaves the headers out.
    headers: Mapping[str, str] = field(repr=False)
    body: bytes | None = None


@dataclass(frozen=True)
class Response:
    status: int
    body: bytes


# Sends one request and returns the answer, also for an HTTP error status. Tests pass one that
# answers from saved responses, so no test calls HackerOne.
Transport = Callable[[Request], Response]


def urllib_transport(request: Request) -> Response:
    """Sends the request as the environment says, through http_proxy or https_proxy when
    they are set, as a researcher's network may need for api.hackerone.com."""
    return _send(urllib.request.build_opener(_NoRedirects), request)


def direct_transport(request: Request) -> Response:
    """Sends the request straight to its host, never through a proxy from the environment. The
    mock platform server is on the local network, so a proxy would only get a copy of the
    report (requirement S4)."""
    no_proxy = urllib.request.ProxyHandler({})
    return _send(urllib.request.build_opener(_NoRedirects, no_proxy), request)


def _send(opener: urllib.request.OpenerDirector, request: Request) -> Response:
    sent = urllib.request.Request(
        request.url, data=request.body, headers=dict(request.headers), method=request.method
    )
    try:
        with opener.open(sent, timeout=TIMEOUT_SECONDS) as answer:
            return Response(answer.status, answer.read())
    except urllib.error.HTTPError as error:
        return Response(error.code, error.read())
    except (urllib.error.URLError, TimeoutError, OSError) as error:
        reason = getattr(error, "reason", error)
        raise HackerOneError(f"can't reach {_host(request.url)}: {reason}") from None


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect could send the authentication header to another host, so none is followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


@dataclass(frozen=True)
class Asset:
    """One structured scope of a program: an asset in scope, or one it lists as out of scope."""

    remote_id: str
    asset_type: str
    identifier: str
    eligible_for_submission: bool
    eligible_for_bounty: bool
    max_severity: str | None = None
    instruction: str | None = None

    @property
    def in_scope(self) -> bool:
        return self.eligible_for_submission


@dataclass(frozen=True)
class Credentials:
    username: str
    token: str

    def __repr__(self) -> str:
        return f"Credentials(username={self.username!r}, token=...)"

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Credentials":
        """The API name and token from the environment. Raises HackerOneError naming the
        variables that are missing."""
        missing = [name for name in (USERNAME_VARIABLE, TOKEN_VARIABLE) if not env.get(name)]
        if missing:
            raise HackerOneError(f"set {' and '.join(missing)} in .env to use the Hacker API")
        return cls(env[USERNAME_VARIABLE], env[TOKEN_VARIABLE])

    def header(self) -> str:
        pair = f"{self.username}:{self.token}".encode()
        return "Basic " + base64.b64encode(pair).decode("ascii")


# The mock platform server's own Basic authentication (requirement S4, app.platform.mock_server).
# Not a secret: it keeps the researcher's HackerOne token from ever being sent to the mock.
MOCK_CREDENTIALS = Credentials("sieve", "mock-platform")


def check_handle(handle: str) -> str:
    if not isinstance(handle, str) or not HANDLE.match(handle):
        raise ValueError(
            f"{handle!r} is not a HackerOne program handle: use lowercase letters, digits, _ and -"
        )
    return handle


class HackerOneClient:
    def __init__(
        self,
        credentials: Credentials,
        base_url: str = HACKERONE_API,
        transport: Transport = urllib_transport,
    ):
        self.credentials = credentials
        self.base_url = base_url.rstrip("/")
        self.transport = transport

    def structured_scopes(self, handle: str) -> list[Asset]:
        """Every structured scope of the program, page after page. Raises HackerOneError when
        HackerOne refuses or answers with something that isn't a list of scopes."""
        handle = check_handle(handle)
        query = urllib.parse.urlencode({"page[size]": PAGE_SIZE})
        url = f"{self.base_url}/hackers/programs/{handle}/structured_scopes?{query}"
        assets: list[Asset] = []
        for _ in range(MAX_PAGES):
            page = self._get(url, handle)
            data = page.get("data")
            if not isinstance(data, list):
                raise HackerOneError(f"HackerOne's answer for {handle} has no list of scopes")
            assets.extend(_asset(item) for item in data)
            links = page.get("links") or {}
            if not isinstance(links, dict):
                raise HackerOneError(
                    f"HackerOne's answer for {handle} has links that aren't an object"
                )
            following = links.get("next")
            if not following:
                return assets
            if not isinstance(following, str) or _host(following) != _host(self.base_url):
                # The token goes only to the API's own host.
                raise HackerOneError(f"HackerOne's next page for {handle} is on another host")
            url = following
        raise HackerOneError(f"{handle} has more than {MAX_PAGES} pages of scopes")

    def _get(self, url: str, handle: str) -> dict:
        response = self.transport(
            Request(
                "GET",
                url,
                {"Authorization": self.credentials.header(), "Accept": "application/json"},
            )
        )
        if response.status == 401:
            raise HackerOneError(
                f"HackerOne refused the API name and token in {USERNAME_VARIABLE} and "
                f"{TOKEN_VARIABLE}"
            )
        if response.status in (403, 404):
            raise HackerOneError(
                f"HackerOne has no program {handle} that this API name can read "
                f"(HTTP {response.status})"
            )
        if response.status != 200:
            raise HackerOneError(f"HackerOne answered HTTP {response.status} for {handle}")
        try:
            page = json.loads(response.body)
        except ValueError, UnicodeDecodeError:
            raise HackerOneError(f"HackerOne's answer for {handle} is not JSON") from None
        if not isinstance(page, dict):
            raise HackerOneError(f"HackerOne's answer for {handle} is not a JSON object")
        return page


def _asset(item: object) -> Asset:
    if not isinstance(item, dict) or not isinstance(item.get("attributes"), dict):
        raise HackerOneError("a structured scope in HackerOne's answer has no attributes")
    attributes = item["attributes"]
    remote_id = item.get("id")
    asset_type = attributes.get("asset_type")
    identifier = attributes.get("asset_identifier")
    if not isinstance(remote_id, (str, int)) or isinstance(remote_id, bool):
        raise HackerOneError("a structured scope in HackerOne's answer has no ID")
    if not isinstance(asset_type, str) or not isinstance(identifier, str) or not identifier:
        raise HackerOneError(f"structured scope {remote_id} has no asset type or identifier")
    # The ID, the type and the identifier are printed in the scope listing, so a control
    # character, such as an escape sequence that clears the terminal, is refused.
    for name, value in (
        ("ID", str(remote_id)),
        ("asset type", asset_type),
        ("identifier", identifier),
    ):
        if any(unicodedata.category(c) in ("Cc", "Cf", "Zl", "Zp") for c in value):
            raise HackerOneError(f"a structured scope's {name} has a control character: {value!r}")
    return Asset(
        remote_id=str(remote_id),
        asset_type=asset_type,
        identifier=identifier.strip(),
        eligible_for_submission=attributes.get("eligible_for_submission") is True,
        eligible_for_bounty=attributes.get("eligible_for_bounty") is True,
        max_severity=_text(attributes.get("max_severity")),
        instruction=_text(attributes.get("instruction")),
    )


def _text(value: object) -> str | None:
    return value if isinstance(value, str) and value else None


def _host(url: str) -> str:
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        return ""
    return f"{parts.scheme}://{parts.netloc.lower()}"
