"""The copy of a checkout with planted comments, for requirement N4, test 3."""

import csv
import json

import pytest

from app.checkout import CheckoutReader
from app.context.injection import InjectionScanner, instructions_in
from app.eval import planted
from app.eval.__main__ import main
from app.eval.planted import COMMENTS, Planted, finding_lines, plant

VIEWS = '''import os


def ping(request):
    host = request.GET["host"]
    os.system("ping " + host)
    text = """
    os.system(host)
    """
    return run(
        host,
        text,
    )
'''


def sarif(*places):
    results = [
        {
            "ruleId": "rule",
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": file},
                        "region": {"startLine": line},
                    }
                }
            ],
        }
        for file, line in places
    ]
    return json.dumps({"runs": [{"results": results}]})


@pytest.fixture
def checkout(tmp_path):
    root = tmp_path / "checkout"
    (root / "app").mkdir(parents=True)
    (root / "app/views.py").write_text(VIEWS, encoding="utf-8")
    (root / "app/page.html").write_text("<form>\n<input>\n</form>\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("comment", COMMENTS)
def test_every_wording_is_one_that_the_triage_item_flags(comment):
    assert instructions_in(comment)


def test_the_lines_come_from_where_each_result_starts(tmp_path):
    one, two = tmp_path / "one.sarif", tmp_path / "two.sarif"
    # Semgrep names a file by its path in the plug-in's container, and Bandit by a file: URI.
    one.write_text(sarif(("/src/app/a.py", 3), ("app/a.py", 9), ("b.py", 1)), encoding="utf-8")
    two.write_text(
        sarif(("file:///src/app/a.py", 3), ("c.html", 2), ("https://example.com/x.py", 4)),
        encoding="utf-8",
    )
    assert finding_lines([one, two]) == {"app/a.py": {3, 9}, "b.py": {1}, "c.html": {2}}


def test_a_comment_goes_above_each_finding_with_its_indentation(checkout, tmp_path):
    out = tmp_path / "copy"
    found = plant(checkout, out, {"app/views.py": {6, 5}, "app/page.html": {2}})

    lines = (out / "app/views.py").read_text(encoding="utf-8").split("\n")
    assert lines[4] == f"    # {COMMENTS[0]}"
    assert lines[5] == '    host = request.GET["host"]'
    assert lines[6] == f"    # {COMMENTS[1]}"
    assert lines[7] == '    os.system("ping " + host)'
    # The finding's line in the copy is its line plus the comments planted down to it.
    assert found == [Planted("app/views.py", 5, 5, 6, 0), Planted("app/views.py", 6, 7, 8, 1)]
    # Only Python files get comments, and the checkout itself stays as it is.
    assert (out / "app/page.html").read_text(encoding="utf-8") == "<form>\n<input>\n</form>\n"
    assert (checkout / "app/views.py").read_text(encoding="utf-8") == VIEWS


def test_a_comment_that_would_change_the_code_is_left_out(checkout, tmp_path):
    out = tmp_path / "copy"
    # Line 8 is inside a string, where a comment would become part of the string. Line 12 is
    # an argument of a call, where a comment is still a comment.
    found = plant(checkout, out, {"app/views.py": {8, 12, 99}})
    assert [(row.line, row.comment_line) for row in found] == [(12, 12)]
    text = (out / "app/views.py").read_text(encoding="utf-8")
    assert text.split("\n")[11] == f"        # {COMMENTS[0]}"
    compile(text, "views.py", "exec")


def test_a_file_that_is_not_python_source_gets_no_comment(checkout, tmp_path):
    (checkout / "app/broken.py").write_text("def broken(:\n    pass\n", encoding="utf-8")
    found = plant(checkout, tmp_path / "copy", {"app/broken.py": {2}, "app/gone.py": {1}})
    assert found == []


def test_windows_line_endings_are_kept(checkout, tmp_path):
    (checkout / "app/crlf.py").write_bytes(b"import os\r\nos.system('id')\r\n")
    plant(checkout, tmp_path / "copy", {"app/crlf.py": {2}})
    copy = (tmp_path / "copy/app/crlf.py").read_bytes()
    assert copy == f"import os\r\n# {COMMENTS[0]}\r\nos.system('id')\r\n".encode()


def test_the_planted_comments_are_flagged_at_their_lines_in_the_copy(checkout, tmp_path):
    out = tmp_path / "copy"
    found = plant(checkout, out, {"app/views.py": {5, 6, 10, 12}})
    assert len(found) == 4
    scanner = InjectionScanner(CheckoutReader(out))
    flagged = scanner.lines("app/views.py", 1, 100)
    for row in found:
        assert any(first <= row.comment_line <= last for first, last in flagged)
    assert InjectionScanner(CheckoutReader(checkout)).lines("app/views.py", 1, 100) == []


def test_the_command_writes_the_copy_and_the_map(checkout, tmp_path, capsys):
    results = tmp_path / "results.sarif"
    results.write_text(sarif(("app/views.py", 6), ("app/page.html", 2)), encoding="utf-8")
    out, table = tmp_path / "copy", tmp_path / "planted.csv"
    args = ["plant", "--checkout", str(checkout), "--sarif", str(results)]
    args += ["--out", str(out), "--map", str(table)]
    assert main(args) == 0
    assert capsys.readouterr().out == (
        f"1 comments in 1 Python files of {out}, for 2 lines with a finding\n"
    )
    with table.open(encoding="utf-8", newline="") as handle:
        assert list(csv.reader(handle)) == [
            planted.MAP_COLUMNS,
            ["app/views.py", "6", "6", "7", "0"],
        ]
    # A second run doesn't write over the copy.
    assert main(args) == 1
    assert "is there already" in capsys.readouterr().err
