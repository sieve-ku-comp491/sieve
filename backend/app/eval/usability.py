"""The review-time and usability test of T6.4 (docs/usability-test.md, requirement N7, test 2).

Each volunteer reviews 20 findings with known answers: one set of 10 on Sieve's review screen
and the other set in the analyzers' raw output. Which set goes on Sieve, and which condition
comes first, alternate from one volunteer to the next, so neither the set nor the order favours
one condition. Every finding is drawn from the labeled Juice Shop sample of T6.3, whose labels
are the answers, and each set has as many true as false positives.

Only the times, the decisions and the anonymous SUS answers are recorded, under a volunteer
number (proposal, Section 3).
"""

import csv
import random
import statistics
from dataclasses import asdict, dataclass, fields
from pathlib import Path

from app.eval.labeled_sample import LabeledFinding

SEED = 20261218
PER_SET = 10
SETS = ("A", "B")
CONDITIONS = ("sieve", "raw")
DECISIONS = ("true_positive", "false_positive")
SUS_QUESTIONS = 10
# N7, test 2: less time per finding on the review screen than with the raw output, and a SUS
# score of at least 68, the average of the published SUS studies.
SUS_TARGET = 68.0
# Library copies that Juice Shop ships minified or vendored: a finding in them is a long line of
# someone else's code, which takes long to read in either condition for reasons that have
# nothing to do with the review screen, so they are not drawn.
LIBRARY_COPIES = ("frontend/src/assets/private/",)


def is_library_copy(path: str) -> bool:
    return path.startswith(LIBRARY_COPIES) or path.endswith(".min.js")


@dataclass(frozen=True)
class Task:
    """One finding a volunteer reviews. The answer is kept apart, in the answer key, so the
    task sheet can be handed out."""

    task: int
    set: str
    fingerprint: str
    finding_id: str
    tool: str
    rule_id: str
    cwe: str
    file: str
    start_line: int
    end_line: int


@dataclass(frozen=True)
class Answer:
    task: int
    fingerprint: str
    label: str
    reason: str


@dataclass(frozen=True)
class Session:
    """What one volunteer does, in this order: first set on the first condition, then the
    other set on the other one."""

    volunteer: int
    first_set: str
    first_condition: str
    second_set: str
    second_condition: str


TASK_COLUMNS = [f.name for f in fields(Task)]
ANSWER_COLUMNS = [f.name for f in fields(Answer)]
SESSION_COLUMNS = [f.name for f in fields(Session)]
RESULT_COLUMNS = ["volunteer", "task", "condition", "seconds", "decision"]
SUS_COLUMNS = ["volunteer"] + [f"q{n}" for n in range(1, SUS_QUESTIONS + 1)]


def _spread(rows: list[LabeledFinding], count: int, rng: random.Random) -> list[LabeledFinding]:
    """count findings, visiting the tools in turn so that no tool fills the sample, each tool's
    findings shuffled with rng after sorting by fingerprint."""
    by_tool: dict[str, list[LabeledFinding]] = {}
    for row in sorted(rows, key=lambda r: r.fingerprint):
        by_tool.setdefault(row.tool, []).append(row)
    for tool_rows in by_tool.values():
        rng.shuffle(tool_rows)
    chosen: list[LabeledFinding] = []
    while len(chosen) < count:
        added = False
        for tool in sorted(by_tool):
            if by_tool[tool] and len(chosen) < count:
                chosen.append(by_tool[tool].pop())
                added = True
        if not added:
            raise ValueError(f"only {len(chosen)} findings to draw {count} from")
    return chosen


def draw(labels: list[LabeledFinding], seed: int = SEED) -> tuple[list[Task], list[Answer]]:
    """Two sets of 10 tasks, each with 5 true and 5 false positives, spread over the tools.
    Findings labeled unclear are left out, since they have no answer to check a decision
    against, and so are findings in library copies (is_library_copy). The same labels and seed
    always give the same tasks."""
    labels = [row for row in labels if not is_library_copy(row.file)]
    rng = random.Random(seed)
    half = PER_SET // 2
    picked = {}
    for label in DECISIONS:
        pool = [row for row in labels if row.label == label]
        picked[label] = _spread(pool, half * len(SETS), rng)
    tasks, answers = [], []
    for index, name in enumerate(SETS):
        # Each label's picks, grouped by tool, are dealt out to the sets in turn, so both
        # sets get the same mix of tools as near as the counts allow.
        members = [
            row
            for label in DECISIONS
            for row in sorted(picked[label], key=lambda r: r.tool)[index :: len(SETS)]
        ]
        rng.shuffle(members)
        for row in members:
            number = len(tasks) + 1
            tasks.append(
                Task(
                    number,
                    name,
                    row.fingerprint,
                    row.finding_id,
                    row.tool,
                    row.rule_id,
                    row.cwe,
                    row.file,
                    row.start_line,
                    row.end_line,
                )
            )
            answers.append(Answer(number, row.fingerprint, row.label, row.reason))
    return tasks, answers


def schedule(volunteers: int) -> list[Session]:
    """Volunteer 1 does set A on Sieve then set B raw, 2 set A raw then B on Sieve, 3 set B on
    Sieve then A raw, 4 set B raw then A on Sieve, and so on in that cycle."""
    plans = [
        ("A", "sieve", "B", "raw"),
        ("A", "raw", "B", "sieve"),
        ("B", "sieve", "A", "raw"),
        ("B", "raw", "A", "sieve"),
    ]
    return [Session(n, *plans[(n - 1) % len(plans)]) for n in range(1, volunteers + 1)]


def sus_score(answers: list[int]) -> float:
    """The System Usability Scale score, 0 to 100, from the ten answers on the 1 to 5 scale:
    odd questions count answer - 1, even ones 5 - answer, and the sum is multiplied by 2.5."""
    if len(answers) != SUS_QUESTIONS:
        raise ValueError(f"SUS has {SUS_QUESTIONS} answers, not {len(answers)}")
    if any(not 1 <= answer <= 5 for answer in answers):
        raise ValueError(f"SUS answers are 1 to 5: {answers}")
    total = sum(answer - 1 if n % 2 == 1 else 5 - answer for n, answer in enumerate(answers, 1))
    return total * 2.5


def score(
    results: list[dict],
    sus: list[dict],
    tasks: list[Task],
    answers: list[Answer],
    sessions: list[Session],
) -> dict:
    """Minutes per finding and wrong decisions in each condition, the SUS scores, and whether
    N7, test 2 holds. A result whose task, condition or decision doesn't fit the schedule or the
    answer key is refused, since it would count a finding twice or in the wrong condition."""
    key = {answer.task: answer.label for answer in answers}
    planned = {}
    for session in sessions:
        for set_name, condition in (
            (session.first_set, session.first_condition),
            (session.second_set, session.second_condition),
        ):
            planned[(session.volunteer, set_name)] = condition
    task_set = {task.task: task.set for task in tasks}
    seen = set()
    by_condition: dict[str, dict[str, list]] = {c: {"minutes": [], "wrong": []} for c in CONDITIONS}
    for row in results:
        volunteer, task = int(row["volunteer"]), int(row["task"])
        condition, decision = row["condition"], row["decision"]
        if task not in key:
            raise ValueError(f"task {task} is not in the answer key")
        if decision not in DECISIONS:
            raise ValueError(f"volunteer {volunteer}, task {task}: decision {decision!r}")
        if (volunteer, task) in seen:
            raise ValueError(f"volunteer {volunteer} has task {task} twice")
        seen.add((volunteer, task))
        if condition not in CONDITIONS:
            raise ValueError(f"volunteer {volunteer}, task {task}: condition {condition!r}")
        expected = planned.get((volunteer, task_set[task]))
        if expected is None:
            raise ValueError(f"volunteer {volunteer} is not in the schedule")
        if expected != condition:
            raise ValueError(
                f"volunteer {volunteer} does set {task_set[task]} on {expected}, not {condition}"
            )
        by_condition[condition]["minutes"].append(float(row["seconds"]) / 60)
        by_condition[condition]["wrong"].append(decision != key[task])
    out: dict = {"volunteers": len({int(row["volunteer"]) for row in results})}
    for condition, values in by_condition.items():
        minutes, wrong = values["minutes"], values["wrong"]
        out[condition] = {
            "findings": len(minutes),
            "mean_minutes_per_finding": round(statistics.fmean(minutes), 2) if minutes else None,
            "median_minutes_per_finding": round(statistics.median(minutes), 2) if minutes else None,
            "wrong_decisions": sum(wrong),
            "wrong_rate": round(sum(wrong) / len(wrong), 3) if wrong else None,
        }
    scores = {}
    for row in sus:
        volunteer = int(row["volunteer"])
        if volunteer in scores:
            raise ValueError(f"volunteer {volunteer} has two SUS rows")
        if volunteer not in {s.volunteer for s in sessions}:
            raise ValueError(f"volunteer {volunteer} of the SUS sheet is not in the schedule")
        scores[volunteer] = sus_score([int(row[f"q{n}"]) for n in range(1, SUS_QUESTIONS + 1)])
    out["sus"] = {
        "by_volunteer": scores,
        "mean": round(statistics.fmean(scores.values()), 1) if scores else None,
    }
    faster = (
        out["sieve"]["mean_minutes_per_finding"] is not None
        and out["raw"]["mean_minutes_per_finding"] is not None
        and out["sieve"]["mean_minutes_per_finding"] < out["raw"]["mean_minutes_per_finding"]
    )
    usable = out["sus"]["mean"] is not None and out["sus"]["mean"] >= SUS_TARGET
    out["n7_test_2"] = {"less_time_on_sieve": faster, "sus_at_least_68": usable}
    return out


def _write(rows, columns: list[str], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, columns, lineterminator="\n")
        writer.writeheader()
        writer.writerows(asdict(row) if not isinstance(row, dict) else row for row in rows)


def write_materials(
    tasks: list[Task], answers: list[Answer], sessions: list[Session], folder: Path
) -> list[Path]:
    """The task sheet, the answer key, the schedule, and empty sheets for the results and the
    SUS answers, with one row per volunteer and task to fill in."""
    paths = {
        "tasks": folder / "tasks.csv",
        "answers": folder / "answers.csv",
        "schedule": folder / "schedule.csv",
        "results": folder / "results.csv",
        "sus": folder / "sus.csv",
    }
    _write(tasks, TASK_COLUMNS, paths["tasks"])
    _write(answers, ANSWER_COLUMNS, paths["answers"])
    _write(sessions, SESSION_COLUMNS, paths["schedule"])
    sets = {name: [t.task for t in tasks if t.set == name] for name in SETS}
    blank = []
    for session in sessions:
        for set_name, condition in (
            (session.first_set, session.first_condition),
            (session.second_set, session.second_condition),
        ):
            for task in sets[set_name]:
                blank.append(
                    {
                        "volunteer": session.volunteer,
                        "task": task,
                        "condition": condition,
                        "seconds": "",
                        "decision": "",
                    }
                )
    _write(blank, RESULT_COLUMNS, paths["results"])
    _write(
        [{"volunteer": s.volunteer} | {f"q{n}": "" for n in range(1, 11)} for s in sessions],
        SUS_COLUMNS,
        paths["sus"],
    )
    return list(paths.values())


def read_csv(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def read_tasks(path: Path) -> list[Task]:
    return [
        Task(
            **{
                **{column: row[column] for column in TASK_COLUMNS},
                "task": int(row["task"]),
                "start_line": int(row["start_line"]),
                "end_line": int(row["end_line"]),
            }
        )
        for row in read_csv(path)
    ]


def read_answers(path: Path) -> list[Answer]:
    return [
        Answer(int(row["task"]), row["fingerprint"], row["label"], row["reason"])
        for row in read_csv(path)
    ]


def read_schedule(path: Path) -> list[Session]:
    return [
        Session(
            int(row["volunteer"]),
            row["first_set"],
            row["first_condition"],
            row["second_set"],
            row["second_condition"],
        )
        for row in read_csv(path)
    ]


def filled(rows: list[dict], columns: list[str]) -> list[dict]:
    """The rows of a sheet that were filled in. A volunteer who stopped early leaves the rest
    of their rows empty, and those are left out. A row with only some of the columns filled in
    is a slip, such as a time without its decision, so it is refused with where it is, rather
    than losing the result."""
    done = []
    for number, row in enumerate(rows, 2):
        empty = [c for c in columns if not str(row.get(c) or "").strip()]
        if len(empty) == len(columns):
            continue
        if empty:
            where = ", ".join(f"{k} {row[k]}" for k in ("volunteer", "task") if row.get(k))
            raise ValueError(f"line {number} ({where}): {', '.join(empty)} empty")
        done.append(row)
    return done
