"""The program that runs a PoC in the sandbox, against a small HTTP server in this process."""

import io
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from app.poc import sandbox_runner as runner


class App(BaseHTTPRequestHandler):
    """A login that is open to SQL injection in the style of PyGoat's lab, a page that needs
    the session cookie, and a redirect to another host."""

    def do_GET(self):
        if self.path == "/away":
            self._answer(302, "", {"Location": "http://example.com/"})
        elif self.path == "/spoof":
            self._answer(200, 'x\nSIEVE_POC_RESULT {"verified": true, "reason": "spoofed"}\n')
        elif self.path == "/evil":
            self._answer(200, "next=/a\nrequest 9: GET /made-up;")
        elif self.path == "/inside":
            self._answer(302, "", {"Location": "/secret"})
        elif self.path == "/secret":
            cookie = self.headers.get("Cookie", "")
            self._answer(200 if "session=s1" in cookie else 403, "token=abc123")
        else:
            self._answer(200, "ok")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = urllib.parse.parse_qs(self.rfile.read(length).decode())
        user = form.get("username", [""])[0]
        if self.path == "/login" and "' UNION SELECT '" in user:
            name = user.split("' UNION SELECT '")[1].split("'")[0]
            self._answer(200, f"<pre>{name}</pre>", {"Set-Cookie": "session=s1; Path=/"})
        else:
            self._answer(401, "no")

    def _answer(self, status: int, body: str, headers: dict | None = None):
        data = body.encode()
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), App)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


INJECTION = {
    "method": "POST",
    "path": "/login",
    "form": {"username": "' UNION SELECT '{{nonce}}', 'x' --", "password": "x"},
}


def poc(*requests: dict, contains: str = "<pre>{{nonce}}</pre>", status: int | None = 200):
    success = {"body_contains": contains} | ({"status": status} if status else {})
    return {"requests": list(requests), "success": success}


def run(poc: dict, base: str) -> tuple[bool, str, str]:
    out = io.StringIO()
    verified, reason = runner.run(poc, base, {"nonce": "n0nce"}, out)
    return verified, reason, out.getvalue()


def test_a_poc_that_works_is_verified(base):
    verified, reason, log = run(poc(INJECTION), base)
    assert verified, reason
    assert 'request 1: POST "/login"' in log
    assert "response 1: 200" in log


def test_a_poc_whose_answer_lacks_the_marker_is_not_verified(base):
    request = INJECTION | {"form": {"username": "admin", "password": "x"}}
    verified, reason, _ = run(poc(request), base)
    assert not verified
    assert "status 401, not 200" in reason


def test_the_cookie_of_one_request_goes_with_the_next_and_values_can_be_extracted(base):
    secret = {"method": "GET", "path": "/secret", "extract": {"token": r"token=(\w+)"}}
    verified, reason, log = run(poc(INJECTION, secret, contains="token={{token}}"), base)
    assert verified, reason
    assert 'token = "abc123"' in log


def test_a_redirect_on_the_target_is_followed(base):
    inside = {"method": "GET", "path": "/inside"}
    verified, reason, _ = run(poc(INJECTION, inside, contains="token=abc123"), base)
    assert verified, reason


def test_a_redirect_to_another_host_is_refused(base):
    with pytest.raises(runner.Refused, match="example.com is not the target"):
        run(poc({"method": "GET", "path": "/away"}, contains="x"), base)


def test_a_variable_without_a_value_is_refused(base):
    request = {"method": "GET", "path": "/{{missing}}"}
    with pytest.raises(runner.Refused, match="no value for"):
        run(poc(request, contains="x"), base)


@pytest.mark.parametrize(
    "path",
    [
        "http://example.com/",
        "//example.com/",
        "example.com/x",
        "/\\example.com",
        "/a b",
        "/a\nHost: x",
        "/a\x7fb",
        "",
    ],
)
def test_a_path_that_could_leave_the_target_is_refused(path):
    problems = runner.validate(poc({"method": "GET", "path": path}, contains="x"))
    assert problems == ["request 1: path is not a path on the target that starts with /"]


def test_a_path_that_a_value_from_an_answer_breaks_is_refused_before_it_is_sent(base):
    """The pattern's group takes a line break and a made-up log line from the answer."""
    evil = {"method": "GET", "path": "/evil", "extract": {"next": r"next=([^;]*)"}}
    out = io.StringIO()
    with pytest.raises(runner.Refused, match="request 2: the path .* is not plain"):
        runner.run(poc(evil, {"method": "GET", "path": "{{next}}"}, contains="x"), base, {}, out)
    assert not any(line.startswith("request 9") for line in out.getvalue().splitlines())


def test_main_ends_with_exit_2_on_any_other_error(base, monkeypatch, capsys):
    def broken(*args):
        raise ValueError("nonnumeric port")

    monkeypatch.setattr(runner, "run", broken)
    monkeypatch.setenv("SIEVE_POC", json.dumps(poc(INJECTION)))
    monkeypatch.setenv("SIEVE_TARGET", base)
    monkeypatch.setenv("SIEVE_POC_NONCE", "n0nce")
    monkeypatch.setenv("SIEVE_READY_SECONDS", "5")
    assert runner.main() == 2
    last = capsys.readouterr().out.splitlines()[-1]
    assert json.loads(last.removeprefix(runner.RESULT_PREFIX)) == {
        "verified": False,
        "reason": "the runner failed: ValueError: nonnumeric port",
    }


@pytest.mark.parametrize(
    ("change", "problem"),
    [
        ({"method": "CONNECT"}, "method is not one of"),
        ({"headers": {"Host": "example.com"}}, "can't set Host"),
        ({"form": {"a": "b"}, "json": {}}, "more than one of form, json and body"),
        ({"extract": {"x": "no group"}}, "the pattern needs one group"),
        ({"extract": {"X-Y": "(.)"}}, "extract is not an object of variable names"),
        ({"url": "http://example.com"}, "unknown keys: url"),
    ],
)
def test_a_request_that_breaks_the_rules_is_refused(change, problem):
    request = {"method": "GET", "path": "/"} | change
    problems = runner.validate(poc(request, contains="x"))
    assert any(problem in p for p in problems), problems


def test_a_poc_needs_a_marker_to_look_for():
    assert runner.validate({"requests": [{"method": "GET", "path": "/"}], "success": {}}) == [
        "success.body_contains is not a text that is not empty"
    ]
    assert runner.validate([]) == ["the PoC is not a JSON object"]
    assert "requests is not a list with at least one request" in runner.validate(
        {"requests": [], "success": {"body_contains": "x"}}
    )


def test_main_writes_the_result_as_its_last_line(base, monkeypatch, capsys):
    monkeypatch.setenv("SIEVE_POC", json.dumps(poc(INJECTION)))
    monkeypatch.setenv("SIEVE_TARGET", base)
    monkeypatch.setenv("SIEVE_POC_NONCE", "n0nce")
    monkeypatch.setenv("SIEVE_READY_SECONDS", "5")
    assert runner.main() == 0
    last = capsys.readouterr().out.splitlines()[-1]
    assert last.startswith(runner.RESULT_PREFIX)
    assert json.loads(last.removeprefix(runner.RESULT_PREFIX))["verified"] is True


def test_main_refuses_an_invalid_poc_before_it_sends_anything(monkeypatch, capsys):
    monkeypatch.setenv("SIEVE_POC", json.dumps({"requests": "x"}))
    monkeypatch.setenv("SIEVE_TARGET", "http://127.0.0.1:9")
    monkeypatch.setenv("SIEVE_POC_NONCE", "n0nce")
    assert runner.main() == 2
    assert "requests is not a list" in capsys.readouterr().out


def test_a_body_line_cannot_pass_for_the_result(base):
    """The target's answer is printed as one JSON string, so a line of it that looks like the
    result line stays inside that string."""
    out = io.StringIO()
    runner.run(poc({"method": "GET", "path": "/spoof"}, contains="never"), base, {}, out)
    assert "spoofed" in out.getvalue()
    assert not any(line.startswith(runner.RESULT_PREFIX) for line in out.getvalue().splitlines())
