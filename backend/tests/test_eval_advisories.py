"""The second set of CVEs for the severity check, picked from GitHub's reviewed advisories
(requirement F4, test 4). The tests answer for GitHub and the NVD, so they need no network."""

import csv
import hashlib

import pytest

from app.eval import advisories, expected, nvd, sources
from app.eval.__main__ import main
from app.eval.advisories import Cache, Candidate, Changed, candidates, changed_methods, commits
from app.eval.cve_severity import CWE_NAMES

OLD = """package org.x;

public class Files {
    public String read(String name) {
        return name;
    }

    public String keep(String name) {
        return name;
    }

    public String check(String name) {
        String clean = name.trim();
        return clean;
    }
}
"""
NEW = """package org.x;

public class Files {
    public String read(String name) {
        return name.replace("..", "");
    }

    public String keep(String name) {
        return name;
    }

    public String check(String name) {
        String clean = name.trim();
        if (clean.contains("..")) throw new IllegalArgumentException(name);
        return clean;
    }

    public String added(String name) {
        return name;
    }
}
"""
FILES = "src/main/java/org/x/Files.java"
FILES_TEST = "src/test/java/org/x/FilesTest.java"
V31 = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"


class FakeGitHub:
    """Answers for GitHub: advisories by CWE, commits and repositories by endpoint, and files
    by path and commit."""

    def __init__(self, advisories_by_cwe=None, answers=None, files=None):
        self._advisories = advisories_by_cwe or {}
        self._answers = answers or {}
        self._files = files or {}
        self.asked = []

    def advisories(self, cwe, published_from=None):
        self.asked.append((cwe, published_from))
        return self._advisories.get(cwe, [])

    def api(self, endpoint):
        if endpoint.count("/") == 2:
            return self._answers.get(endpoint, {"size": 1000})
        return self._answers.get(endpoint)

    def file(self, owner, repo, path, ref):
        return self._files.get((path, ref))


def advisory(cve, cwes, *refs, home="https://github.com/o/r", **fields):
    return {
        "ghsa_id": f"GHSA-{cve}",
        "cve_id": cve,
        "cwes": [{"cwe_id": cwe} for cwe in cwes],
        "references": list(refs),
        "source_code_location": home,
        "withdrawn_at": None,
        "nvd_published_at": "2024-01-02T00:00:00Z",
        **fields,
    }


def commit(sha, parent, *files, day="2026-11-01"):
    return {
        "sha": sha,
        "parents": [{"sha": parent}],
        "files": list(files),
        "commit": {"committer": {"date": f"{day}T10:00:00Z"}},
    }


def changed(path, status="modified"):
    return {"filename": path, "status": status}


def record(published="2024-01-02T00:00:00.000", vector=V31):
    metrics = {}
    if vector:
        data = {"vectorString": vector, "baseScore": 7.5}
        metrics = {
            "cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": data}]
        }
    return {"published": published, "metrics": metrics}


def order(cve):
    return hashlib.sha256((advisories.SALT + cve).encode()).hexdigest()


def one_fix(*others, **fields):
    """GitHub with CVE-2020-0001, a CWE-22 advisory whose fix changes read and check of FILES,
    and the other advisories given."""
    fixed = advisory("CVE-2020-0001", ["CWE-22"], "https://github.com/o/r/commit/abcdef1", **fields)
    return FakeGitHub(
        {"CWE-22": [fixed, *others]},
        {"repos/o/r/commits/abcdef1": commit("fix", "parent", changed(FILES))},
        {(FILES, "parent"): OLD, (FILES, "fix"): NEW},
    )


def test_candidates_keep_advisories_with_one_cwe_of_the_check_in_the_order_of_their_hash():
    log = []
    found = candidates(
        [
            advisory("CVE-2020-0001", ["CWE-22", "CWE-23"]),
            advisory("CVE-2020-0002", ["CWE-22"]),
            advisory("CVE-2020-0003", ["CWE-22", "CWE-79"]),
            advisory("CVE-2020-0004", ["CWE-22"], withdrawn_at="2024-02-01T00:00:00Z"),
            advisory("CVE-2020-0005", ["CWE-22"]),
            advisory("CVE-2026-0006", ["CWE-79"], nvd_published_at="2026-10-18T10:00:00Z"),
            advisory("CVE-2026-63436", ["CWE-22"]),
            advisory("CVE-2020-0007", ["CWE-94"]),
            advisory("CVE-2020-0002", ["CWE-22"]),
            {**advisory("", ["CWE-22"]), "cve_id": None},
        ],
        bench={"CVE-2020-0005"},
        log=lambda *line: log.append(line),
    )
    cwe22 = sorted(["CVE-2020-0001", "CVE-2020-0002"], key=order)
    assert [c.cve_id for c in found["CWE-22"]] == cwe22
    assert [c.cve_id for c in found["CWE-94"]] == ["CVE-2020-0007"]
    assert found["CWE-79"] == [] and found["CWE-78"] == []
    assert all(isinstance(c, Candidate) and c.cwe == "CWE-22" for c in found["CWE-22"])
    assert sorted(log) == [
        ("CVE-2020-0003", "skip", "CWEs of the check: ['CWE-22', 'CWE-79']"),
        ("CVE-2020-0004", "skip", "withdrawn"),
        ("CVE-2020-0005", "skip", "in CWE-Bench-Java"),
        ("CVE-2026-0006", "skip", "a recent CVE"),
        ("CVE-2026-63436", "skip", "a recent CVE"),
    ]


def test_for_the_recent_cves_a_related_cwe_counts_and_the_date_is_left_to_the_nvd():
    log = []
    found = candidates(
        [
            advisory("CVE-2026-0001", ["CWE-23"], nvd_published_at="2026-11-03T10:00:00Z"),
            advisory("CVE-2026-0002", ["CWE-22", "CWE-23"]),
            advisory("CVE-2026-0003", ["CWE-73", "CWE-36"]),
            advisory("CVE-2026-0004", ["CWE-95", "CWE-200"]),
            advisory("CVE-2026-0005", ["CWE-23", "CWE-79"]),
            advisory("CVE-2026-63436", ["CWE-22"]),
            advisory("CVE-2026-0006", ["CWE-22"], withdrawn_at="2026-11-04T00:00:00Z"),
            advisory("CVE-2026-0007", ["CWE-89"]),
        ],
        bench=set(),
        log=lambda *line: log.append(line),
        recent=True,
    )
    # A CVE keeps the CWE of the check when it has it, and else its lowest related CWE.
    assert {c.cve_id: c.cwe for c in found["CWE-22"]} == {
        "CVE-2026-0001": "CWE-23",
        "CVE-2026-0002": "CWE-22",
        "CVE-2026-0003": "CWE-36",
        "CVE-2026-63436": "CWE-22",
    }
    assert [(c.cve_id, c.cwe) for c in found["CWE-94"]] == [("CVE-2026-0004", "CWE-95")]
    assert sorted(log) == [
        ("CVE-2026-0005", "skip", "CWEs of the check: ['CWE-23', 'CWE-79']"),
        ("CVE-2026-0006", "skip", "withdrawn"),
        ("CVE-2026-0007", "skip", "CWEs of the check: []"),
    ]


def test_commit_references_put_the_project_repository_first():
    found = commits(
        advisory(
            "CVE-2020-0001",
            ["CWE-22"],
            "https://github.com/fork/r/commit/aaaaaaa1",
            "https://github.com/o/r/security/advisories/GHSA-x",
            "https://github.com/O/R/commit/bbbbbbbbbb2.patch",
            "https://github.com/o/r/pull/7/commits/ccccccc3",
            "https://github.com/O/R/commit/bbbbbbbbbb2#diff-1",
            "https://example.com/o/r/commit/ddddddd4",
        )
    )
    assert found == [("O", "R", "bbbbbbbbbb2"), ("o", "r", "ccccccc3"), ("fork", "r", "aaaaaaa1")]


def test_changed_methods_are_the_methods_of_the_parent_that_the_fix_changed():
    github = FakeGitHub(
        answers={"repos/o/r/commits/fix": commit("fix", "parent", changed(FILES))},
        files={(FILES, "parent"): OLD, (FILES, "fix"): NEW},
    )
    result = changed_methods(github, "o", "r", "fix")
    # read has a changed line and check lines added inside it. keep is the same, and added is
    # only in the fix.
    assert result == Changed("parent", [(FILES, 4, 6, "read"), (FILES, 12, 15, "check")])


def test_a_renamed_file_is_read_at_its_old_path_in_the_parent():
    old_path = "src/main/java/org/old/Files.java"
    github = FakeGitHub(
        answers={
            "repos/o/r/commits/fix": commit(
                "fix", "parent", {**changed(FILES, "renamed"), "previous_filename": old_path}
            )
        },
        files={(old_path, "parent"): OLD, (FILES, "fix"): NEW},
    )
    result = changed_methods(github, "o", "r", "fix")
    assert [method[0] for method in result.methods] == [old_path, old_path]


def test_changed_methods_say_why_a_commit_has_none():
    files = {(FILES, "parent"): OLD, (FILES, "fix"): OLD}
    only_tests = commit("fix", "parent", changed(FILES_TEST), changed("README.md"))
    added = commit("fix", "parent", changed(FILES, "added"))
    many = commit("fix", "parent", *(changed(f"src/main/java/F{n}.java") for n in range(31)))
    no_parent = {"sha": "fix", "parents": [], "files": []}
    for answer, reason in [
        (only_tests, "no changed method outside tests that the parent has"),
        (added, "no changed method outside tests that the parent has"),
        (many, "31 Java files changed"),
        (no_parent, "a commit without a parent"),
        (None, "commit not found"),
    ]:
        github = FakeGitHub(answers={"repos/o/r/commits/fix": answer}, files=files)
        assert changed_methods(github, "o", "r", "fix") == reason


def test_select_takes_each_cwe_up_to_its_quota_and_says_why_it_passed_over_the_others(
    monkeypatch,
):
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 2, "CWE-79": 1})
    ids = ["CVE-2020-0001", "CVE-2020-0002", "CVE-2020-0003", "CVE-2020-0004", "CVE-2020-0005"]
    ids.sort(key=order)
    big, no_vector, recent, first, second = ids
    found = {
        cve: advisory(cve, ["CWE-22"], f"https://github.com/o/r/commit/{cve[-4:]}aaa")
        for cve in ids
    }
    found[big] = advisory(big, ["CWE-22"], "https://github.com/o/big/commit/0001aaa", home="")
    answers = {
        f"repos/o/r/commits/{cve[-4:]}aaa": commit("fix", "parent", changed(FILES)) for cve in ids
    }
    answers["repos/o/big"] = {"size": advisories.MAX_REPO_KB + 1}
    github = FakeGitHub(
        {"CWE-22": list(found.values()), "CWE-79": [advisory("CVE-2021-0001", ["CWE-79"])]},
        answers,
        {(FILES, "parent"): OLD, (FILES, "fix"): NEW},
    )
    records = {
        no_vector: record(vector=""),
        recent: record(published="2026-10-20T00:00:00.000"),
        first: record(),
        second: record(),
    }
    selection = advisories.select(github, records.get, set(), lambda cve: "2026-12-08")

    assert [row.cve_id for row in selection.cves] == [first, second]
    row = selection.cves[0]
    assert (row.cwe, row.repository, row.vulnerable_commit) == (
        "CWE-22",
        "https://github.com/o/r",
        "parent",
    )
    assert (row.cvss_version, row.cvss_vector, row.cvss_score) == ("3.1", V31, "7.5")
    assert (row.cvss_source, row.checked_on, row.project) == (
        "nvd@nist.gov",
        "2026-12-08",
        f"o__r_{first}",
    )
    assert [(loc.case_id, loc.method, loc.commit) for loc in selection.locations] == [
        (first, "read", "parent"),
        (first, "check", "parent"),
        (second, "read", "parent"),
        (second, "check", "parent"),
    ]
    reasons = {cve: (outcome, reason) for cve, outcome, reason in selection.log}
    assert reasons[big] == ("skip", f"o/big is {advisories.MAX_REPO_KB + 1} KB")
    assert reasons[no_vector] == ("skip", "no CVSS 3 or 4 vector in the NVD")
    assert reasons[recent] == (
        "skip",
        "a recent CVE, published in the NVD on 2026-10-20T00:00:00.000",
    )
    assert reasons["CVE-2021-0001"] == ("skip", "no GitHub commit reference")
    assert reasons[first][0] == reasons[second][0] == "take"


def test_a_cve_the_nvd_does_not_have_is_passed_over(monkeypatch):
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 1})
    selection = advisories.select(one_fix(), lambda cve: None, set(), lambda cve: "2026-12-08")
    assert selection.cves == [] and selection.log == [("CVE-2020-0001", "skip", "not in the NVD")]


@pytest.mark.parametrize("published", ["2026-10-17T23:59:59.000", "2024-01-01T00:00:00.000"])
def test_a_cve_published_before_the_recent_ones_counts(published, monkeypatch):
    # GitHub has no NVD date for some older advisories, and then the NVD record's own decides.
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 1})
    github = one_fix(nvd_published_at=None)
    selection = advisories.select(github, lambda cve: record(published), set(), lambda cve: "x")
    assert [row.cve_id for row in selection.cves] == ["CVE-2020-0001"]


def test_the_recent_cves_are_those_the_nvd_published_after_both_models_with_no_quota(
    monkeypatch,
):
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 1})
    ids = ["CVE-2026-0001", "CVE-2026-0002", "CVE-2026-0003"]
    listed = [
        advisory(cve, [cwe], f"https://github.com/o/r/commit/{cve[-4:]}aaa")
        for cve, cwe in zip(ids, ["CWE-22", "CWE-23", "CWE-22"], strict=True)
    ]
    github = FakeGitHub(
        {"CWE-22": [listed[0], listed[2]], "CWE-23": [listed[1], listed[0]]},
        {
            f"repos/o/r/commits/{cve[-4:]}aaa": commit("fix", "parent", changed(FILES))
            for cve in ids
        },
        {(FILES, "parent"): OLD, (FILES, "fix"): NEW},
    )
    records = {
        "CVE-2026-0001": record(published="2026-10-18T00:00:00.000"),
        "CVE-2026-0002": record(published="2026-12-01T09:00:00.000"),
        "CVE-2026-0003": record(published="2026-10-17T23:59:59.000"),
    }
    selection = advisories.select(github, records.get, set(), lambda cve: "x", recent=True)

    # GitHub is asked for each related CWE, and only for what it published lately.
    assert github.asked == [
        (cwe, advisories.RECENT_SEARCH_FROM) for cwe in ["CWE-22", "CWE-23", "CWE-36", "CWE-73"]
    ]
    assert sorted((row.cve_id, row.cwe) for row in selection.cves) == [
        ("CVE-2026-0001", "CWE-22"),
        ("CVE-2026-0002", "CWE-23"),
    ]
    assert {row.dataset for row in selection.locations} == {advisories.RECENT_DATASET}
    # The log says when the fix was first public, which can be before the NVD's record.
    assert (
        "CVE-2026-0002",
        "take",
        "CWE-23 o/r@parent, first fix commit 2026-11-01, in the NVD 2026-12-01",
    ) in (selection.log)
    assert (
        "CVE-2026-0003",
        "skip",
        "not recent, published in the NVD on 2026-10-17T23:59:59.000",
    ) in (selection.log)


def test_github_is_asked_for_recent_advisories_under_a_cache_name_of_their_own(tmp_path):
    asked = []

    class Recorded(advisories.GitHub):
        def _get(self, url, accept):
            asked.append(url)
            return b'[{"cve_id": "CVE-2026-0001"}]', {}

    github = Recorded("token", Cache(tmp_path))
    assert github.advisories("CWE-23", "2026-09-01") == [{"cve_id": "CVE-2026-0001"}]
    assert github.advisories("CWE-23") == [{"cve_id": "CVE-2026-0001"}]
    assert github.advisories("CWE-23", "2026-09-01") == [{"cve_id": "CVE-2026-0001"}]
    assert [url.split("?")[1] for url in asked] == [
        "ecosystem=maven&cwes=23&type=reviewed&per_page=100&published=%3E%3D2026-09-01",
        "ecosystem=maven&cwes=23&type=reviewed&per_page=100",
    ]
    assert sorted(path.name for path in (tmp_path / "advisories").iterdir()) == [
        "cwe-23-from-2026-09-01.json",
        "cwe-23.json",
    ]


def test_the_files_written_are_what_severity_reads(tmp_path, monkeypatch):
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 1})
    selection = advisories.select(one_fix(), lambda cve: record(), set(), lambda cve: "2026-12-08")
    advisories.write(selection, tmp_path)
    assert [row.cve_id for row in nvd.read_cves(tmp_path / "cves.csv")] == ["CVE-2020-0001"]
    rows = expected.read_csv(tmp_path / "locations.csv")
    assert [
        (row.dataset, row.file, row.start_line, row.end_line, row.method, row.real) for row in rows
    ] == [
        (advisories.DATASET, FILES, 4, 6, "read", True),
        (advisories.DATASET, FILES, 12, 15, "check", True),
    ]
    with (tmp_path / "selection.csv").open(encoding="utf-8") as handle:
        assert next(csv.reader(handle)) == ["cve_id", "outcome", "reason"]


def test_the_cache_answers_a_key_it_has_without_asking_again(tmp_path):
    cache = Cache(tmp_path)
    asked = []
    for _ in range(2):
        value = cache.get("github", "api:repos/o/r", lambda: asked.append(1) or {"size": 5})
        assert value == {"size": 5}
    assert asked == [1]
    assert cache.get("nvd", "CVE-2020-0001", lambda: {"record": None}) == {"record": None}
    assert (tmp_path / "nvd" / "CVE-2020-0001.json").exists()


@pytest.fixture
def bench(tmp_path, monkeypatch):
    """A checkout of CWE-Bench-Java at its commit, as far as the command can tell, whose only
    CVE is CVE-2020-0002."""
    monkeypatch.setenv("SIEVE_EVAL_DIR", str(tmp_path / "data"))
    monkeypatch.setattr(sources, "is_fetched", lambda source, root=None: True)
    info = tmp_path / "data/sources/cwe-bench-java/data/project_info.csv"
    info.parent.mkdir(parents=True)
    info.write_text("cve_id,project_slug\nCVE-2020-0002,o__r_CVE-2020-0002\n", encoding="utf-8")
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setattr(advisories, "QUOTA", {"CWE-22": 1})
    monkeypatch.setattr(advisories, "nvd_lookup", lambda cache, key: lambda cve: record())
    monkeypatch.setattr(advisories, "checked_on", lambda cache: lambda cve: "2026-12-08")


def test_the_command_writes_the_lists(tmp_path, monkeypatch, capsys, bench):
    made = []
    github = one_fix(advisory("CVE-2020-0002", ["CWE-22"], "https://github.com/o/r/commit/abcdef2"))
    monkeypatch.setattr(
        advisories, "GitHub", lambda token, cache: made.append((token, cache.folder)) or github
    )
    out = tmp_path / "out"
    assert main(["advisory-cves", "--out", str(out)]) == 0
    printed = capsys.readouterr()
    assert printed.out == f"1 CVEs (1 CWE-22) and 2 locations in {out}\n"
    assert "no GITHUB_TOKEN" in printed.err
    assert made == [("", tmp_path / "data/advisory-cves")]
    assert [row.cve_id for row in nvd.read_cves(out / "cves.csv")] == ["CVE-2020-0001"]
    with (out / "selection.csv").open(encoding="utf-8") as handle:
        assert ["CVE-2020-0002", "skip", "in CWE-Bench-Java"] in list(csv.reader(handle))


def test_the_command_writes_the_recent_cves_to_their_own_folder(
    tmp_path, monkeypatch, capsys, bench
):
    github = one_fix(nvd_published_at="2026-11-03T10:00:00Z")
    monkeypatch.setattr(advisories, "GitHub", lambda token, cache: github)
    monkeypatch.setattr(
        advisories, "nvd_lookup", lambda cache, key: lambda cve: record("2026-11-03T10:00:00.000")
    )
    monkeypatch.setattr(advisories, "RECENT_OUT_DIR", tmp_path / "recent")
    assert main(["advisory-cves", "--recent"]) == 0
    assert capsys.readouterr().out == (
        f"1 CVEs (1 CWE-22) and 2 locations in {tmp_path / 'recent'}\n"
    )
    rows = expected.read_csv(tmp_path / "recent" / "locations.csv")
    assert {row.dataset for row in rows} == {advisories.RECENT_DATASET}


def test_the_command_stops_when_github_fails(tmp_path, monkeypatch, capsys, bench):
    class Failing(FakeGitHub):
        def advisories(self, cwe):
            raise advisories.GitHubError("https://api.github.com/advisories: HTTP 401")

    monkeypatch.setattr(advisories, "GitHub", lambda token, cache: Failing())
    out = tmp_path / "out"
    assert main(["advisory-cves", "--out", str(out)]) == 1
    assert "HTTP 401" in capsys.readouterr().err
    assert not out.exists()


def test_the_committed_lists_follow_the_rule():
    cves = nvd.read_cves(advisories.OUT_DIR / "cves.csv")
    rows = expected.read_csv(advisories.OUT_DIR / "locations.csv")
    counts = {cwe: sum(row.cwe == cwe for row in cves) for cwe in advisories.QUOTA}
    # GitHub has only 11 CWE-78 CVEs that fit the rule.
    assert counts == {"CWE-22": 49, "CWE-79": 29, "CWE-94": 19, "CWE-78": 11}
    assert {row.case_id for row in rows} == {row.cve_id for row in cves}
    assert all(row.cvss_vector and row.vulnerable_commit for row in cves)
    assert not {row.cve_id for row in cves} & {row.cve_id for row in nvd.read_cves()}


def test_the_committed_recent_cves_are_in_no_other_list():
    cves = nvd.read_cves(advisories.RECENT_OUT_DIR / "cves.csv")
    rows = expected.read_csv(advisories.RECENT_OUT_DIR / "locations.csv")
    assert cves and {row.case_id for row in rows} == {row.cve_id for row in cves}
    assert all(row.cvss_vector and row.vulnerable_commit for row in cves)
    others = nvd.read_cves() + nvd.read_cves(advisories.OUT_DIR / "cves.csv")
    assert not {row.cve_id for row in cves} & {row.cve_id for row in others}
    # Each has the CWE of a check or one related to it, which the item's message can name.
    counted = {cwe for group in advisories.RELATED.values() for cwe in group}
    assert {row.cwe for row in cves} <= counted & set(CWE_NAMES)


def test_the_first_fix_is_the_earliest_commit_that_the_advisory_names():
    listed = advisory(
        "CVE-2026-0001",
        ["CWE-22"],
        "https://github.com/o/r/commit/abcdef1",
        "https://github.com/o/r/commit/abcdef2",
        "https://github.com/o/gone/commit/abcdef3",
    )
    github = FakeGitHub(
        answers={
            "repos/o/r/commits/abcdef1": commit("fix", "parent", day="2026-08-14"),
            "repos/o/r/commits/abcdef2": commit("early", "older", day="2026-04-17"),
        }
    )
    assert advisories.first_fix(github, listed) == "2026-04-17"
    assert advisories.first_fix(github, advisory("CVE-2026-0002", ["CWE-22"])) == ""
