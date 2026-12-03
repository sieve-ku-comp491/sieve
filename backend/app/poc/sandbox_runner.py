"""The program that runs a PoC inside the sandbox's PoC container (docs/poc.md).

The worker passes this file's source to `python -I -c` in a pinned Python image, so it uses the
standard library only and imports nothing from Sieve. It reads the PoC from SIEVE_POC, waits for
the target at SIEVE_TARGET to answer, sends the PoC's requests in order with one cookie jar, and
checks the success condition on the last response. Every request goes to SIEVE_TARGET: a path
that is not a plain path, and a redirect to another host, are refused.

Its last line of output is RESULT_PREFIX and a JSON object with verified and reason. Response
bodies are printed as JSON strings, so no line of a body can start with that prefix.
"""

import http.cookiejar
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

RESULT_PREFIX = "SIEVE_POC_RESULT "
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}
MAX_REQUESTS = 20
MAX_BODY_BYTES = 1024 * 1024
SHOWN_BODY_CHARS = 2000
REQUEST_SECONDS = 30
VARIABLE = re.compile(r"\{\{([a-z_][a-z0-9_]*)\}\}")
NAME = re.compile(r"^[a-z_][a-z0-9_]*$")
REQUEST_KEYS = {"method", "path", "headers", "form", "json", "body", "extract"}


class Refused(Exception):
    """The PoC asks for something the sandbox doesn't do."""


def validate(poc: object) -> list[str]:
    """Why the PoC can't run, empty when it can. app.poc.models checks the same rules before a
    PoC is saved, and this runs them again in the container."""
    if not isinstance(poc, dict):
        return ["the PoC is not a JSON object"]
    problems = []
    requests = poc.get("requests")
    if not isinstance(requests, list) or not requests:
        problems.append("requests is not a list with at least one request")
        requests = []
    if len(requests) > MAX_REQUESTS:
        problems.append(f"requests has more than {MAX_REQUESTS} entries")
    for number, request in enumerate(requests, 1):
        problems += [f"request {number}: {p}" for p in _request_problems(request)]
    success = poc.get("success")
    if not isinstance(success, dict):
        problems.append("success is not an object")
    else:
        contains = success.get("body_contains")
        if not isinstance(contains, str) or not contains.strip():
            problems.append("success.body_contains is not a text that is not empty")
        status = success.get("status")
        if status is not None and not (isinstance(status, int) and 100 <= status <= 599):
            problems.append("success.status is not an HTTP status")
        unknown = sorted(set(success) - {"body_contains", "status"})
        if unknown:
            problems.append(f"success has unknown keys: {', '.join(unknown)}")
    unknown = sorted(set(poc) - {"requests", "success"})
    if unknown:
        problems.append(f"the PoC has unknown keys: {', '.join(unknown)}")
    return problems


def _request_problems(request: object) -> list[str]:
    if not isinstance(request, dict):
        return ["not an object"]
    problems = []
    method = request.get("method")
    if method not in METHODS:
        problems.append(f"method is not one of {', '.join(sorted(METHODS))}")
    path = request.get("path")
    if not isinstance(path, str) or not _plain_path(path):
        problems.append("path is not a path on the target that starts with /")
    bodies = [key for key in ("form", "json", "body") if key in request]
    if len(bodies) > 1:
        problems.append("has more than one of form, json and body")
    if "form" in request and not _text_map(request["form"]):
        problems.append("form is not an object of texts")
    if "body" in request and not isinstance(request["body"], str):
        problems.append("body is not a text")
    if "headers" in request:
        headers = request["headers"]
        if not _text_map(headers):
            problems.append("headers is not an object of texts")
        elif any(name.lower() in ("host", "content-length") for name in headers):
            problems.append("headers can't set Host or Content-Length")
    if "extract" in request:
        extract = request["extract"]
        if not _text_map(extract) or not all(NAME.match(name) for name in extract):
            problems.append("extract is not an object of variable names and patterns")
        else:
            for name, pattern in extract.items():
                try:
                    if re.compile(pattern).groups != 1:
                        problems.append(f"extract {name}: the pattern needs one group")
                except re.error:
                    problems.append(f"extract {name}: the pattern is not a regular expression")
    unknown = sorted(set(request) - REQUEST_KEYS)
    if unknown:
        problems.append(f"unknown keys: {', '.join(unknown)}")
    return problems


def _plain_path(path: str) -> bool:
    """A path such as /rest/user/login?x=1, with no scheme, host, backslash, space or control
    character, so the request can only go to the target."""
    if not path.startswith("/") or path.startswith("//") or "\\" in path:
        return False
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in path):
        return False
    parts = urllib.parse.urlsplit(path)
    return not parts.scheme and not parts.netloc


def _text_map(value: object) -> bool:
    return isinstance(value, dict) and all(
        isinstance(k, str) and isinstance(v, str) for k, v in value.items()
    )


def substitute(value: object, variables: dict[str, str]) -> object:
    """value with every {{name}} replaced, in texts and inside lists and objects. A name with no
    value is refused, so a PoC never sends a placeholder by mistake."""
    if isinstance(value, str):

        def one(match: re.Match) -> str:
            name = match.group(1)
            if name not in variables:
                raise Refused(f"no value for {{{{{name}}}}}")
            return variables[name]

        return VARIABLE.sub(one, value)
    if isinstance(value, list):
        return [substitute(item, variables) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, variables) for key, item in value.items()}
    return value


class SameTarget(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to the target itself."""

    def __init__(self, netloc: str):
        self.netloc = netloc

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(urllib.parse.urljoin(req.full_url, newurl))
        if target.scheme != "http" or target.netloc != self.netloc:
            raise Refused(f"a redirect to {target.scheme}://{target.netloc} is not the target")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def opener_for(base: str) -> urllib.request.OpenerDirector:
    """An opener with a cookie jar that never uses a proxy and follows redirects only to base."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()),
        SameTarget(urllib.parse.urlsplit(base).netloc),
    )


def send(opener, base: str, request: dict) -> tuple[int, str]:
    """Sends one request and returns its status and body. A 4xx or 5xx answer is an answer."""
    data = None
    headers = dict(request.get("headers", {}))
    if "form" in request:
        data = urllib.parse.urlencode(request["form"]).encode()
        headers.setdefault("Content-Type", "application/x-www-form-urlencoded")
    elif "json" in request:
        data = json.dumps(request["json"]).encode()
        headers.setdefault("Content-Type", "application/json")
    elif "body" in request:
        data = request["body"].encode()
    headers.setdefault("Accept-Encoding", "identity")
    req = urllib.request.Request(
        base + request["path"], data=data, headers=headers, method=request["method"]
    )
    try:
        with opener.open(req, timeout=REQUEST_SECONDS) as response:
            return response.status, _read(response)
    except urllib.error.HTTPError as error:
        return error.code, _read(error)


def _read(response) -> str:
    return response.read(MAX_BODY_BYTES).decode("utf-8", errors="replace")


def wait_for(base: str, path: str, seconds: float, out) -> bool:
    """Whether the target answers path with a status below 500 within seconds."""
    opener = opener_for(base)
    started = time.monotonic()
    while time.monotonic() - started < seconds:
        try:
            status, _ = send(opener, base, {"method": "GET", "path": path})
            if status < 500:
                print(f"target ready after {time.monotonic() - started:.1f} s", file=out)
                return True
        except OSError:
            pass
        time.sleep(1)
    return False


def run(poc: dict, base: str, variables: dict[str, str], out) -> tuple[bool, str]:
    """Sends the requests and checks the success condition on the last answer."""
    opener = opener_for(base)
    variables = dict(variables)
    status, body = 0, ""
    for number, request in enumerate(poc["requests"], 1):
        request = substitute(request, variables)
        # A value extracted from an answer can change the path, so it is checked again, and it
        # goes into the log as a JSON string, so it can't add a line of its own.
        if not _plain_path(request["path"]):
            raise Refused(f"request {number}: the path {json.dumps(request['path'])} is not plain")
        print(f"request {number}: {request['method']} {json.dumps(request['path'])}", file=out)
        status, body = send(opener, base, request)
        print(f"response {number}: {status}, {len(body)} characters", file=out)
        print(f"  body: {json.dumps(body[:SHOWN_BODY_CHARS])}", file=out)
        for name, pattern in request.get("extract", {}).items():
            match = re.search(pattern, body)
            if match is None:
                return False, f"request {number}: no match for {name}"
            variables[name] = match.group(1)
            print(f"  {name} = {json.dumps(variables[name])}", file=out)
    success = substitute(poc["success"], variables)
    if success.get("status") is not None and status != success["status"]:
        return False, f"the last answer has status {status}, not {success['status']}"
    if success["body_contains"] not in body:
        return False, f"the last answer doesn't contain {json.dumps(success['body_contains'])}"
    return True, f"the last answer contains {json.dumps(success['body_contains'])}"


def main() -> int:
    out = sys.stdout
    try:
        poc = json.loads(os.environ["SIEVE_POC"])
        base = os.environ["SIEVE_TARGET"].rstrip("/")
        ready_path = os.environ.get("SIEVE_READY_PATH", "/")
        ready_seconds = float(os.environ.get("SIEVE_READY_SECONDS", "120"))
        variables = {"nonce": os.environ["SIEVE_POC_NONCE"]}
    except (KeyError, ValueError) as error:
        return _result(out, False, f"the sandbox gave no usable {error}", 2)
    problems = validate(poc)
    if problems:
        return _result(out, False, "; ".join(problems), 2)
    print(f"target {base}", file=out)
    if not wait_for(base, ready_path, ready_seconds, out):
        return _result(out, False, f"the target didn't answer within {ready_seconds:.0f} s", 2)
    try:
        verified, reason = run(poc, base, variables, out)
    except Refused as error:
        return _result(out, False, f"refused: {error}", 2)
    except OSError as error:
        return _result(out, False, f"the request failed: {error}", 2)
    except Exception as error:
        # Such as the InvalidURL of http.client. Whatever it is, the PoC didn't run to its end.
        return _result(out, False, f"the runner failed: {type(error).__name__}: {error}", 2)
    return _result(out, verified, reason, 0 if verified else 1)


def _result(out, verified: bool, reason: str, code: int) -> int:
    print(RESULT_PREFIX + json.dumps({"verified": verified, "reason": reason}), file=out)
    out.flush()
    return code


if __name__ == "__main__":
    sys.exit(main())
