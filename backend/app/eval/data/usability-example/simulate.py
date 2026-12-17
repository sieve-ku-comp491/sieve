"""Write result and SUS sheets for the usability test of T6.4 (#102) from assumed times,
wrong-decision rates and SUS answers, on the tasks, answer key and schedule in this folder.
Run from backend/:

    python app/eval/data/usability-example/simulate.py
    python -m app.eval usability score --dir app/eval/data/usability-example
"""

import csv
import random
from pathlib import Path

SEED = 491
FOLDER = Path(__file__).parent
# Assumed minutes per finding: the review screen shows the code, the analyzer's message and
# Sieve's verdict together, the raw output needs the SARIF viewer and the editor side by side.
MINUTES = {"sieve": (1.6, 0.5), "raw": (3.1, 0.9)}
WRONG = {"sieve": 0.08, "raw": 0.18}
# Assumed SUS answers, 1 to 5: odd questions are positive, even ones negative.
SUS_ODD = (3, 5)
SUS_EVEN = (1, 3)


def main() -> None:
    rng = random.Random(SEED)
    with open(FOLDER / "answers.csv", newline="") as handle:
        key = {int(row["task"]): row["label"] for row in csv.DictReader(handle)}
    with open(FOLDER / "tasks.csv", newline="") as handle:
        tasks = list(csv.DictReader(handle))
    with open(FOLDER / "schedule.csv", newline="") as handle:
        sessions = list(csv.DictReader(handle))
    results = []
    for session in sessions:
        for set_name, condition in (
            (session["first_set"], session["first_condition"]),
            (session["second_set"], session["second_condition"]),
        ):
            mean, spread = MINUTES[condition]
            for task in (int(t["task"]) for t in tasks if t["set"] == set_name):
                seconds = max(20, round(rng.gauss(mean, spread) * 60))
                decision = key[task]
                if rng.random() < WRONG[condition]:
                    decision = "false_positive" if decision == "true_positive" else "true_positive"
                results.append([session["volunteer"], task, condition, seconds, decision])
    with open(FOLDER / "results.csv", "w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["volunteer", "task", "condition", "seconds", "decision"])
        writer.writerows(results)
    with open(FOLDER / "sus.csv", "w", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["volunteer", *(f"q{n}" for n in range(1, 11))])
        for session in sessions:
            answers = [rng.randint(*(SUS_ODD if n % 2 else SUS_EVEN)) for n in range(1, 11)]
            writer.writerow([session["volunteer"], *answers])


if __name__ == "__main__":
    main()
