"""The mock platform server (requirement S4, docs/platform.md): it stands in for a bug bounty
platform, so submission can be tested without any request reaching a real program.

It answers the report endpoints of the HackerOne Hacker API that a submission uses, with the
same request and answer shapes:

  POST /v1/hackers/reports         takes a report, keeps it and answers 201 with its new ID
  GET  /v1/hackers/reports/{id}    one report it keeps

and two of its own, for tests and for the researcher:

  GET  /submissions                every report it has received, oldest first
  GET  /health                     {"status": "ok"}

It keeps the reports in memory only, and prints one line for each to its log, so
docker compose logs mock-platform shows them. The report endpoints need the mock's own Basic
authentication, MOCK_CREDENTIALS, which are not a secret: the client never sends the
researcher's HackerOne token here.

    python -m app.platform.mock_server --host 0.0.0.0 --port 8090
"""

import argparse
import json
import re
import sys
import threading
from datetime import UTC, datetime
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from app.platform.hackerone import MOCK_CREDENTIALS

DEFAULT_PORT = 8090
MAX_BODY_BYTES = 1_000_000
REQUIRED = ("team_handle", "title", "vulnerability_information", "impact")
OPTIONAL = ("severity_rating", "weakness_id", "structured_scope_id")
SEVERITIES = ("none", "low", "medium", "high", "critical")
REPORT_PATH = re.compile(r"^/v1/hackers/reports/(\d+)$")


class Submissions:
    """The reports the mock server has received, in memory."""

    def __init__(self):
        self._lock = threading.Lock()
        self._reports: list[dict] = []

    def add(self, attributes: dict) -> dict:
        with self._lock:
            report = {
                "id": str(len(self._reports) + 1),
                "type": "report",
                "attributes": {
                    **attributes,
                    "state": "new",
                    "created_at": datetime.now(UTC).isoformat(timespec="milliseconds"),
                },
            }
            self._reports.append(report)
            return report

    def get(self, report_id: str) -> dict | None:
        with self._lock:
            return next((r for r in self._reports if r["id"] == report_id), None)

    def all(self) -> list[dict]:
        with self._lock:
            return list(self._reports)


def problems(body: object) -> list[str]:
    """What is wrong with a report submission, in the Hacker API's terms. Empty when it can be
    kept."""
    if not isinstance(body, dict) or not isinstance(body.get("data"), dict):
        return ["the body needs a data object"]
    data = body["data"]
    if data.get("type") != "report":
        return ["data.type must be report"]
    attributes = data.get("attributes")
    if not isinstance(attributes, dict):
        return ["data.attributes is missing"]
    found = [
        f"{name} can't be blank"
        for name in REQUIRED
        if not isinstance(attributes.get(name), str) or not attributes[name].strip()
    ]
    severity = attributes.get("severity_rating")
    if severity is not None and severity not in SEVERITIES:
        found.append(f"severity_rating must be one of {', '.join(SEVERITIES)}")
    for name in ("weakness_id", "structured_scope_id"):
        value = attributes.get(name)
        if value is not None and (not isinstance(value, int) or isinstance(value, bool)):
            found.append(f"{name} must be an integer")
    unknown = sorted(set(attributes) - {*REQUIRED, *OPTIONAL})
    found.extend(f"{name} is not a report attribute" for name in unknown)
    return found


def make_handler(submissions: Submissions, log=None):
    log = log or (lambda line: print(line, file=sys.stderr, flush=True))

    class Handler(BaseHTTPRequestHandler):
        server_version = "SieveMockPlatform/1"

        def do_GET(self):
            if self.path == "/health":
                return self._send(HTTPStatus.OK, {"status": "ok"})
            if self.path == "/submissions":
                return self._send(HTTPStatus.OK, {"data": submissions.all()})
            match = REPORT_PATH.match(self.path)
            if match:
                if not self._authorized():
                    return None
                report = submissions.get(match.group(1))
                if report is None:
                    return self._error(HTTPStatus.NOT_FOUND, "no such report")
                return self._send(HTTPStatus.OK, {"data": report})
            return self._error(HTTPStatus.NOT_FOUND, f"no endpoint {self.path}")

        def do_POST(self):
            if self.path != "/v1/hackers/reports":
                return self._error(HTTPStatus.NOT_FOUND, f"no endpoint {self.path}")
            if not self._authorized():
                return None
            if not self.headers.get("Content-Type", "").startswith("application/json"):
                return self._error(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
            if not 0 < length <= MAX_BODY_BYTES:
                return self._error(HTTPStatus.BAD_REQUEST, "the body is empty or too large")
            try:
                body = json.loads(self.rfile.read(length))
            except ValueError:
                return self._error(HTTPStatus.BAD_REQUEST, "the body is not JSON")
            found = problems(body)
            if found:
                return self._error(HTTPStatus.UNPROCESSABLE_ENTITY, "; ".join(found))
            report = submissions.add(body["data"]["attributes"])
            attributes = report["attributes"]
            log(f"report {report['id']} for {attributes['team_handle']}: {attributes['title']}")
            return self._send(HTTPStatus.CREATED, {"data": report})

        def _authorized(self) -> bool:
            if self.headers.get("Authorization") == MOCK_CREDENTIALS.header():
                return True
            self._error(HTTPStatus.UNAUTHORIZED, "the mock platform's credentials are needed")
            return False

        def _error(self, status: HTTPStatus, detail: str) -> None:
            self._send(
                status,
                {"errors": [{"status": status.value, "title": status.phrase, "detail": detail}]},
            )

        def _send(self, status: HTTPStatus, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format, *args):
            pass

    return Handler


def serve(
    host: str, port: int, submissions: Submissions | None = None, log=None
) -> ThreadingHTTPServer:
    """A mock server bound to host and port, not yet serving. Port 0 picks a free one. log
    takes each report's line, standard error by default."""
    return ThreadingHTTPServer((host, port), make_handler(submissions or Submissions(), log))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.platform.mock_server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    args = parser.parse_args(argv)
    server = serve(args.host, args.port)
    print(f"mock platform server on {args.host}:{args.port}", file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
