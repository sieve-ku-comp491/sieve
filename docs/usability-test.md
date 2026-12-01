# Review time and usability test

The test of T6.4 (#102) for requirement N7, test 2: does a person decide on a finding faster on Sieve's review screen than in the analyzers' raw output, and is the review screen usable, with a System Usability Scale (SUS) score of at least 68? Three to five students from outside the team each review 20 findings with known answers, half on Sieve and half in the raw output. This page is the protocol the facilitator follows, and `python -m app.eval usability` makes the sheets and scores them (backend/app/eval/usability.py).

## The findings

The 20 findings come from the labeled Juice Shop sample of T6.3 (docs/evaluation.md, "Labeled Juice Shop sample"), so each one has a known answer and a reason. They are drawn in two sets, A and B, of 10 findings each, and each set has 5 true and 5 false positives. Within each label, the findings are spread over the tools and dealt out to the two sets in turn, so for each label a tool has at most one finding more in one set than in the other. Over both labels the sets can differ by two: with the default seed, set A has 5 Gitleaks, 3 Semgrep and 2 ESLint findings, and set B has 4, 5 and 1. Findings labeled unclear are left out, and so are findings in the library copies Juice Shop ships, `frontend/src/assets/private/` and any `.min.js` file: a finding there is one long line of someone else's minified code, slow to read in either condition for reasons that have nothing to do with the review screen. The draw uses the seed 20261218, so the same command always gives the same 20 tasks.

The Benchmarks' answers are not used here. They are answers per test case, not per analyzer finding, so a Benchmark case can't be shown as one finding on the review screen and as one result in the raw output.

## The design

Each volunteer reviews one set on Sieve and the other in the raw output. The set and the order alternate from one volunteer to the next, so neither the set's difficulty nor learning during the session favours one condition:

| Volunteer | First | Then |
|---|---|---|
| 1 | set A on Sieve | set B in the raw output |
| 2 | set A in the raw output | set B on Sieve |
| 3 | set B on Sieve | set A in the raw output |
| 4 | set B in the raw output | set A on Sieve |
| 5 | set A on Sieve | set B in the raw output |

## Before the sessions

1. From backend/, make the sheets for the number of volunteers:

        python -m app.eval usability draw --volunteers 5

   This writes five files to `eval-data/usability/`, which Git ignores:

   - `tasks.csv`: the 20 tasks with their set, fingerprint, tool, rule, CWE, file and lines, without the answers.
   - `answers.csv`: the answer key with each label and its reason. The facilitator keeps it closed during the sessions.
   - `schedule.csv`: the table above.
   - `results.csv`: one empty row for each volunteer and task, in the order they do them, to fill in with the seconds and the decision.
   - `sus.csv`: one empty row for each volunteer, for the ten SUS answers.

2. Scan Juice Shop v20.3.0 at `f189f521266f42c6bd05884468292000cee852ed` through Sieve with the Semgrep, ESLint and Gitleaks plug-in versions of the T6.3 scan. The worker triages the scan when it ends. The same commit and plug-in versions give the same fingerprints (N6, test 2), so every task is in the scan.
3. For the raw output, export the scan's three SARIF files and open the checkout at the same commit in an editor (VS Code) with a SARIF viewer extension. This is what a researcher triages without Sieve: the analyzers' own results and the code.
4. Check each task once in both conditions: find it on the review screen by searching its file, and in the SARIF viewer by its file and line. Don't approve or reject anything while checking.
5. Once the triage run has finished, back up the database from the repo root, so every session can start from the same state:

        docker compose exec -T db sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$POSTGRES_DB"' > eval-data/usability/after-triage.dump

6. Book a 45-minute slot with each volunteer, on the demo laptop or the same laptop for everyone.

## Before each session

Every volunteer works on the same scan, and Sieve saves each Approve and Reject and shows it in the finding's History. Without a reset, a later volunteer could see an earlier one's decision on the same task. So before each session, restore the database to its state after triage:

    docker compose stop backend worker
    docker compose exec -T db sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --clean --if-exists' < eval-data/usability/after-triage.dump
    docker compose start backend worker

Then open the review queue and check that the scan's findings are all `triaged` again, with no History on the first task of the volunteer's Sieve set. In the web app's researcher field, enter the volunteer's number, such as `V3`, never their name: Sieve asks for a name before it saves a decision, and this keeps the session anonymous.

## A session

The facilitator reads this to the volunteer before starting:

> This is a test of a tool our team built for a course project, not a test of you. You will decide for 20 findings from security scanners whether each one is a real vulnerability or a false alarm, 10 of them in our tool and 10 in the scanners' own output. I time each decision and note your answer, and at the end you fill in a short questionnaire. Nothing else is recorded: no name, no screen recording, no audio. Your results are stored under a number. Taking part is voluntary, and you can stop at any time without giving a reason. Shall we start?

Then, for each condition, in the order of `schedule.csv`:

1. Show the condition with one example finding that is not one of the 20 tasks, for at most two minutes: on Sieve, the review queue, the finding detail with the AI's verdict, reasoning, cited lines and severity, and the Approve and Reject buttons; in the raw output, the SARIF viewer and the code.
2. For each task of the set, in the order of `results.csv`: open the finding, say "start" and start the timer. The volunteer reads whatever they want and says "real" or "false alarm". Stop the timer and write the seconds and the decision (`true_positive` or `false_positive`) in `results.csv`. On Sieve, the volunteer's decision is what counts, not the AI's verdict. They may follow the verdict or not. Don't say whether an answer was right.
3. A volunteer who can't decide after 5 minutes gives their best guess, and the time is 300 seconds.

At the end, the volunteer fills in the SUS form below about Sieve's review screen only, and the facilitator copies the ten answers into `sus.csv`.

A volunteer who stops leaves the rest of their rows empty. The score counts only the rows that were filled in.

## The SUS form

Each statement is answered from 1 (strongly disagree) to 5 (strongly agree), about the review screen the volunteer just used (Brooke, 1996).

1. I think that I would like to use this system frequently.
2. I found the system unnecessarily complex.
3. I thought the system was easy to use.
4. I think that I would need the support of a technical person to be able to use this system.
5. I found the various functions in this system were well integrated.
6. I thought there was too much inconsistency in this system.
7. I would imagine that most people would learn to use this system very quickly.
8. I found the system very cumbersome to use.
9. I felt very confident using the system.
10. I needed to learn a lot of things before I could get going with this system.

The score is 0 to 100: odd statements count the answer minus 1, even ones 5 minus the answer, and the sum is multiplied by 2.5. 68 is the average of published SUS studies, and N7 asks for at least that.

## Scoring

From backend/:

    python -m app.eval usability score

The output, as JSON, has for `sieve` and `raw` the findings reviewed, the mean and median minutes per finding, the wrong decisions against the answer key and their share, the SUS score of each volunteer and their mean, and under `n7_test_2` whether Sieve took less time per finding and whether the mean SUS is at least 68. A row whose task isn't in the answer key, whose condition isn't the one `schedule.csv` gives its set for that volunteer, whose decision isn't `true_positive` or `false_positive`, or that repeats a task for the same volunteer stops the score with the reason, since it would count a finding in the wrong place.

docs/evaluation.md gets the numbers with this command, the date of each session, and the number of volunteers. Only the aggregated numbers go into the repository. The sheets stay in `eval-data/usability/` on the facilitator's laptop and are deleted after the course.
