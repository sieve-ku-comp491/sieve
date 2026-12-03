"""The PoC sandbox against a real Docker Engine, with a small stand-in for a target app.

Skipped when Docker isn't running. CI's Ubuntu runners have Docker, so these run there. The
stand-in runs in the PoC image itself, so the tests pull nothing but that one small image.
"""

import uuid

import docker
import pytest

from app.poc.sandbox import LABEL, RUNNER_IMAGE, DockerSandbox
from app.poc.targets import Target

# A login open to SQL injection, as in PyGoat's lab. Before it serves, it tries to reach the
# internet and the host, and prints what happened, which ends up in the check's log.
TARGET_APP = """
import socket, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
for host, port in (("1.1.1.1", 80), ("host.docker.internal", 80), ("example.com", 80)):
    try:
        socket.create_connection((host, port), timeout=3).close()
        print(f"outside {host}: reached", flush=True)
    except OSError as error:
        print(f"outside {host}: unreachable ({type(error).__name__})", flush=True)

class App(BaseHTTPRequestHandler):
    def do_GET(self):
        self.answer("ok")
    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        user = form["username"][0]
        self.answer(f"<pre>{user.split(chr(39))[2]}</pre>" if "UNION" in user else "no")
    def answer(self, body):
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

HTTPServer(("0.0.0.0", 8000), App).serve_forever()
"""

POC = {
    "requests": [
        {
            "method": "POST",
            "path": "/lab",
            "form": {"username": "' UNION SELECT '{{nonce}}', 'x' --", "password": "x"},
        }
    ],
    "success": {"status": 200, "body_contains": "<pre>{{nonce}}</pre>"},
}


@pytest.fixture(scope="module")
def client() -> docker.DockerClient:
    try:
        client = docker.from_env()
        client.ping()
    except Exception:
        pytest.skip("Docker is not running")
    try:
        client.images.get(RUNNER_IMAGE)
    except docker.errors.ImageNotFound:
        repository, digest = RUNNER_IMAGE.split("@")
        client.images.pull(repository.split(":")[0], tag=digest)
    return client


def target(**changes) -> Target:
    fields = {
        "name": "stand-in",
        "repo_url": "https://github.com/example/app",
        "commit": "a" * 40,
        "paths": ("",),
        "image": RUNNER_IMAGE,
        "port": 8000,
        "ready_path": "/",
        "ready_seconds": 60,
        "command": ("python", "-u", "-c", TARGET_APP),
    }
    return Target(**(fields | changes))


def left_behind(client: docker.DockerClient, check_id: str) -> list[str]:
    selector = {"label": f"{LABEL}={check_id}"}
    return [c.name for c in client.containers.list(all=True, filters=selector)] + [
        n.name for n in client.networks.list(filters=selector)
    ]


def test_a_poc_that_works_is_verified_and_nothing_reaches_outside(client):
    check_id = uuid.uuid4().hex[:12]
    result = DockerSandbox(client).run(target(), POC, check_id)
    assert result.status == "verified", result.log
    assert result.target_image_id == result.runner_image_id == client.images.get(RUNNER_IMAGE).id
    for host in ("1.1.1.1", "host.docker.internal", "example.com"):
        assert f"outside {host}: unreachable" in result.log
    # The name isn't even resolved. Older Docker Engines forwarded DNS from internal networks,
    # where a lookup that works would leak the name even though the connection then fails.
    assert "outside example.com: unreachable (gaierror)" in result.log
    assert "reached" not in result.log
    assert left_behind(client, check_id) == []


def test_a_poc_without_its_marker_in_the_answer_is_not_verified(client):
    check_id = uuid.uuid4().hex[:12]
    poc = POC | {"success": {"body_contains": "<pre>admin</pre>"}}
    result = DockerSandbox(client).run(target(), poc, check_id)
    assert result.status == "not_verified", result.log
    assert "doesn't contain" in result.reason
    assert left_behind(client, check_id) == []


def test_a_target_whose_image_is_missing_runs_nothing(client):
    check_id = uuid.uuid4().hex[:12]
    missing = target(image="sieve-test-missing:1", build="docker build -t sieve-test-missing:1 .")
    result = DockerSandbox(client).run(missing, POC, check_id)
    assert result.status == "error"
    assert "build it with docker build" in result.reason
    assert left_behind(client, check_id) == []
