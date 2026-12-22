"""The adapter of uploaded plug-ins, and how their findings are read once they are stored: by the
adapter their run records, since no adapter is named like the tool."""

import uuid
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.adapters import AdapterRegistry
from app.api.deps import Settings
from app.checkout import CheckoutReader
from app.context import ContextCollector
from app.context.store import scan_flagged, scan_items
from app.main import create_app
from app.runner import SarifValidator
from app.runner.runner import PluginRun
from app.store import load_sarif
from app.triage.tools import AgentTools

FIXTURE = Path(__file__).parent / "adapter_fixture"
SARIF = FIXTURE / "semgrep-pygoat.sarif"
MANIFEST = """
name = "othertool"
image = "sieve-plugin-othertool:1.0"
languages = ["python"]
adapter = "sarif"

[versions]
tool = "1.0"
rules = "built in"
"""


def test_findings_are_named_after_the_plugin_and_keep_their_adapter():
    adapter = AdapterRegistry().get("sarif")
    run = PluginRun("run-1", "scan-1", "othertool", "sieve-plugin-othertool:1.0", "1.0", "r")
    findings = adapter.to_findings(
        SarifValidator().validate(SARIF), run, CheckoutReader(FIXTURE / "pygoat")
    ).findings
    assert len(findings) == 9
    assert {(f.tool, f.adapter, f.tool_version) for f in findings} == {
        ("othertool", "sarif", "1.0")
    }
    # Semgrep's CWE tags are read by the shared mapping. Its confidence tags aren't.
    assert all(f.cwe and f.tool_confidence is None for f in findings)


@pytest.fixture
def scan_id(database, tmp_path) -> str:
    manifest = tmp_path / "plugin.toml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    return load_sarif(
        database,
        tmp_path / "data",
        manifest,
        SARIF,
        FIXTURE / "pygoat",
        f"https://example.test/{uuid.uuid4().hex}",
        "2aa4cc14f251e4a780e94e200aed6b36a5b15c21",
    ).scan_id


def code_of_first_finding(database, tmp_path, scan_id: str) -> dict | None:
    settings = Settings(token="t", database_url=database, data_dir=tmp_path / "data")
    client = TestClient(
        create_app(settings), base_url="http://localhost", headers={"Authorization": "Bearer t"}
    )
    first = client.get(f"/scans/{scan_id}/findings").json()["items"][0]
    assert first["tool"] == "othertool"
    return client.get(f"/findings/{first['id']}").json()["code"]


def test_the_review_screen_and_triage_read_the_code_of_an_uploaded_tools_findings(
    database, tmp_path, scan_id
):
    assert code_of_first_finding(database, tmp_path, scan_id)["lines"]

    reader = CheckoutReader(tmp_path / "data" / "scans" / scan_id / "src")
    items = scan_items(database, scan_id, ContextCollector(reader))
    assert len(items) == 9 and all(item.context.code for item in items)
    file = items[0].context.location.file
    assert AgentTools(reader, scan_flagged(database, scan_id)).lines(file)


def test_code_with_a_finding_whose_adapter_is_gone_is_not_shown(database, tmp_path, scan_id):
    with psycopg.connect(database) as conn:
        conn.execute("UPDATE analyzer_runs SET adapter = 'gone' WHERE scan_id = %s", (scan_id,))
    assert code_of_first_finding(database, tmp_path, scan_id) is None
