"""The hand-written PoCs in app/poc/examples, one for each target app (requirement S1)."""

import json
from pathlib import Path

import pytest

from app.poc import sandbox_runner
from app.poc.targets import load_targets

EXAMPLES = sorted((Path(__file__).parents[1] / "app" / "poc" / "examples").glob("*.json"))


def test_there_is_one_for_each_target_app():
    assert [path.stem for path in EXAMPLES] == [
        "juice-shop",
        "pygoat-sql-injection-lab",
        "webgoat",
    ]


@pytest.mark.parametrize("path", EXAMPLES, ids=lambda path: path.stem)
def test_each_runs_on_the_target_of_its_finding(path):
    example = json.loads(path.read_text(encoding="utf-8"))
    targets = {target.name: target for target in load_targets()}
    target = targets[example["target"]]
    assert target.covers(example["finding"]["file"])
    assert sandbox_runner.validate(example["poc"]) == []
    assert example["steps"]
