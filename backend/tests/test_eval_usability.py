"""The review-time and usability test of T6.4 (docs/usability-test.md)."""

import csv
import json
from collections import Counter
from dataclasses import replace
from pathlib import Path

import pytest

from app.eval import labeled_sample, usability
from app.eval.__main__ import main

LABELS = labeled_sample.read_rows(labeled_sample.LABELS_FILE)


def test_the_two_sets_each_have_five_true_and_five_false_positives():
    tasks, answers = usability.draw(LABELS)
    assert [t.task for t in tasks] == list(range(1, 21))
    assert [a.task for a in answers] == list(range(1, 21))
    labels = {a.task: a.label for a in answers}
    counts = Counter((t.set, labels[t.task]) for t in tasks)
    assert counts == {
        ("A", "true_positive"): 5,
        ("A", "false_positive"): 5,
        ("B", "true_positive"): 5,
        ("B", "false_positive"): 5,
    }
    assert len({t.fingerprint for t in tasks}) == 20
    # Every tool is within one finding of even between the sets, for each label.
    by = Counter((t.set, t.tool, labels[t.task]) for t in tasks)
    for tool in {t.tool for t in tasks}:
        for label in usability.DECISIONS:
            assert abs(by[("A", tool, label)] - by[("B", tool, label)]) <= 1


def test_the_answers_are_the_t63_labels_and_unclear_ones_are_left_out():
    known = {row.fingerprint: row.label for row in LABELS}
    _, answers = usability.draw(LABELS)
    assert all(known[a.fingerprint] == a.label for a in answers)
    unclear = [replace(row, label="unclear") for row in LABELS[:30]] + LABELS[30:]
    drawn = {t.fingerprint for t in usability.draw(unclear)[0]}
    assert drawn.isdisjoint(row.fingerprint for row in LABELS[:30])


def test_the_same_seed_draws_the_same_tasks_and_another_seed_others():
    first, _ = usability.draw(LABELS)
    again, _ = usability.draw(list(reversed(LABELS)))
    other, _ = usability.draw(LABELS, seed=1)
    assert first == again
    assert {t.fingerprint for t in first} != {t.fingerprint for t in other}


def test_too_few_labeled_findings_are_refused():
    few = [row for row in LABELS if row.label == "true_positive"][:4] + [
        row for row in LABELS if row.label == "false_positive"
    ]
    with pytest.raises(ValueError, match="only 4 findings"):
        usability.draw(few)


def test_the_set_and_the_order_alternate_between_volunteers():
    sessions = usability.schedule(5)
    plans = [(s.first_set, s.first_condition, s.second_set, s.second_condition) for s in sessions]
    assert plans == [
        ("A", "sieve", "B", "raw"),
        ("A", "raw", "B", "sieve"),
        ("B", "sieve", "A", "raw"),
        ("B", "raw", "A", "sieve"),
        ("A", "sieve", "B", "raw"),
    ]
    assert all(s.first_set != s.second_set for s in sessions)
    assert all(s.first_condition != s.second_condition for s in sessions)


@pytest.mark.parametrize(
    ("answers", "expected"),
    [
        ([3] * 10, 50.0),
        ([5, 1] * 5, 100.0),
        ([1, 5] * 5, 0.0),
        ([4, 2, 4, 2, 4, 2, 4, 2, 4, 2], 75.0),
    ],
)
def test_the_sus_score_follows_brookes_scale(answers, expected):
    assert usability.sus_score(answers) == expected


@pytest.mark.parametrize("answers", [[3] * 9, [3] * 9 + [6], [0] + [3] * 9])
def test_a_sus_form_that_isnt_ten_answers_of_1_to_5_is_refused(answers):
    with pytest.raises(ValueError):
        usability.sus_score(answers)


def _results(tasks, answers, sessions, seconds, wrong_on=()):
    """Every planned row filled in: Sieve takes seconds["sieve"], raw output seconds["raw"],
    and the tasks in wrong_on get the wrong decision."""
    key = {a.task: a.label for a in answers}
    sets = {name: [t.task for t in tasks if t.set == name] for name in usability.SETS}
    rows = []
    for s in sessions:
        for set_name, condition in (
            (s.first_set, s.first_condition),
            (s.second_set, s.second_condition),
        ):
            for task in sets[set_name]:
                right = key[task]
                other = "false_positive" if right == "true_positive" else "true_positive"
                rows.append(
                    {
                        "volunteer": str(s.volunteer),
                        "task": str(task),
                        "condition": condition,
                        "seconds": str(seconds[condition]),
                        "decision": other if (s.volunteer, task) in wrong_on else right,
                    }
                )
    return rows


def test_the_score_gives_minutes_wrong_decisions_and_sus_per_condition():
    tasks, answers = usability.draw(LABELS)
    sessions = usability.schedule(4)
    wrong = {(1, tasks[0].task)}
    results = _results(tasks, answers, sessions, {"sieve": 60, "raw": 150}, wrong)
    sus = [
        {"volunteer": str(n)} | {f"q{q}": "4" if q % 2 else "2" for q in range(1, 11)}
        for n in range(1, 5)
    ]
    out = usability.score(results, sus, tasks, answers, sessions)
    assert out["volunteers"] == 4
    assert out["sieve"]["findings"] == out["raw"]["findings"] == 40
    assert out["sieve"]["mean_minutes_per_finding"] == 1.0
    assert out["raw"]["mean_minutes_per_finding"] == 2.5
    condition_of_wrong = "sieve" if tasks[0].set == "A" else "raw"
    assert out[condition_of_wrong]["wrong_decisions"] == 1
    assert out["sus"]["mean"] == 75.0
    assert out["n7_test_2"] == {"less_time_on_sieve": True, "sus_at_least_68": True}


def test_n7_fails_when_sieve_is_slower_or_the_sus_is_low():
    tasks, answers = usability.draw(LABELS)
    sessions = usability.schedule(2)
    results = _results(tasks, answers, sessions, {"sieve": 200, "raw": 100})
    sus = [{"volunteer": str(n)} | {f"q{q}": "3" for q in range(1, 11)} for n in (1, 2)]
    out = usability.score(results, sus, tasks, answers, sessions)
    assert out["n7_test_2"] == {"less_time_on_sieve": False, "sus_at_least_68": False}


def test_a_result_in_the_wrong_condition_or_counted_twice_is_refused():
    tasks, answers = usability.draw(LABELS)
    sessions = usability.schedule(1)
    results = _results(tasks, answers, sessions, {"sieve": 60, "raw": 60})
    swapped = [dict(results[0], condition="raw" if results[0]["condition"] == "sieve" else "sieve")]
    with pytest.raises(ValueError, match="does set"):
        usability.score(swapped, [], tasks, answers, sessions)
    with pytest.raises(ValueError, match="twice"):
        usability.score(results[:1] * 2, [], tasks, answers, sessions)
    with pytest.raises(ValueError, match="not in the schedule"):
        usability.score([dict(results[0], volunteer="9")], [], tasks, answers, sessions)
    with pytest.raises(ValueError, match="decision"):
        usability.score([dict(results[0], decision="maybe")], [], tasks, answers, sessions)


def test_a_volunteer_who_stopped_counts_only_what_they_did():
    rows = [
        {
            "volunteer": "1",
            "task": "1",
            "condition": "sieve",
            "seconds": "50",
            "decision": "true_positive",
        },
        {"volunteer": "1", "task": "2", "condition": "sieve", "seconds": "", "decision": ""},
    ]
    assert usability.filled(rows, ["seconds", "decision"]) == rows[:1]


def test_a_half_filled_row_is_refused_with_where_it_is():
    rows = [
        {
            "volunteer": "1",
            "task": "1",
            "condition": "sieve",
            "seconds": "50",
            "decision": "true_positive",
        },
        {"volunteer": "1", "task": "2", "condition": "sieve", "seconds": "70", "decision": ""},
    ]
    with pytest.raises(ValueError, match="line 3 \\(volunteer 1, task 2\\): decision empty"):
        usability.filled(rows, ["seconds", "decision"])


def test_two_sus_rows_for_one_volunteer_are_refused():
    tasks, answers = usability.draw(LABELS)
    sessions = usability.schedule(2)
    best = {"volunteer": "1"} | {f"q{q}": "5" if q % 2 else "1" for q in range(1, 11)}
    worst = {"volunteer": "1"} | {f"q{q}": "1" if q % 2 else "5" for q in range(1, 11)}
    with pytest.raises(ValueError, match="two SUS rows"):
        usability.score([], [best, worst], tasks, answers, sessions)
    with pytest.raises(ValueError, match="not in the schedule"):
        usability.score([], [dict(best, volunteer="7")], tasks, answers, sessions)


def test_findings_in_library_copies_are_not_drawn():
    assert usability.is_library_copy("frontend/src/assets/private/three.js")
    assert usability.is_library_copy("frontend/src/assets/private/dat.gui.min.js")
    assert usability.is_library_copy("vendor/jquery.min.js")
    assert not usability.is_library_copy("routes/login.ts")
    for seed in (usability.SEED, 1, 2, 3):
        tasks, _ = usability.draw(LABELS, seed)
        assert not any(usability.is_library_copy(t.file) for t in tasks)


def test_the_command_writes_the_sheets_and_scores_them(tmp_path, capsys):
    assert main(["usability", "draw", "--dir", str(tmp_path), "--volunteers", "3"]) == 0
    names = sorted(p.name for p in tmp_path.iterdir())
    assert names == ["answers.csv", "results.csv", "schedule.csv", "sus.csv", "tasks.csv"]
    with (tmp_path / "tasks.csv").open(encoding="utf-8") as handle:
        assert "label" not in next(csv.reader(handle))
    with (tmp_path / "results.csv").open(encoding="utf-8") as handle:
        blank = list(csv.DictReader(handle))
    assert len(blank) == 60

    tasks = usability.read_tasks(tmp_path / "tasks.csv")
    answers = usability.read_answers(tmp_path / "answers.csv")
    sessions = usability.read_schedule(tmp_path / "schedule.csv")
    done = _results(tasks, answers, sessions[:2], {"sieve": 90, "raw": 180})
    with (tmp_path / "results.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, usability.RESULT_COLUMNS)
        writer.writeheader()
        writer.writerows(done + blank[40:])
    capsys.readouterr()
    assert main(["usability", "score", "--dir", str(tmp_path)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["volunteers"] == 2
    assert out["sieve"]["mean_minutes_per_finding"] == 1.5
    assert out["sus"]["mean"] is None


def test_the_command_reports_a_half_filled_sheet(tmp_path, capsys):
    assert main(["usability", "draw", "--dir", str(tmp_path), "--volunteers", "1"]) == 0
    path = tmp_path / "results.csv"
    lines = path.read_text(encoding="utf-8").splitlines()
    lines[1] = lines[1].replace(",,", ",42,", 1)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    capsys.readouterr()
    assert main(["usability", "score", "--dir", str(tmp_path)]) == 1
    assert "results.csv: line 2" in capsys.readouterr().err


def test_the_command_scores_the_simulated_fixture(capsys):
    """The fixture's sheets are simulated, with the same time and wrong decisions in both
    conditions, so the score shows no difference and N7, test 2 doesn't hold."""
    folder = Path(__file__).parent / "usability_fixture"
    assert main(["usability", "score", "--dir", str(folder)]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["volunteers"] == 5
    for condition in ("sieve", "raw"):
        assert summary[condition]["findings"] == 50
        assert summary[condition]["mean_minutes_per_finding"] == 1.5
        assert summary[condition]["wrong_decisions"] == 5
    assert summary["sus"]["mean"] == 50.0
    assert summary["n7_test_2"] == {"less_time_on_sieve": False, "sus_at_least_68": False}
