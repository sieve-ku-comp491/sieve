# Requirements specification

This document lists what Sieve must do (functional requirements, F) and the qualities it must have (non-functional requirements, N). Each requirement has an acceptance test that someone other than its author can run or check. It expands Table 1 of the project proposal, and later tasks and the final evaluation are checked against it.

Sieve is for security researchers who review public source code, such as hunters on open-source bug bounty programs. It runs static analyzers on a repository, groups duplicate findings, checks each finding for false positives with an LLM, scores its severity, and lets a person approve each finding before a report is exported.

Each requirement names the task where it is built and the task where it is verified. Where the MVP meets each acceptance test, and which issue covers the rest, is in the section Status in the MVP.

## Functional requirements

### F1 Run SARIF analyzers as plug-ins

Sieve runs any analyzer that writes SARIF 2.1.0 as a plug-in, through the plug-in contract in docs/interfaces.md, and stores the findings of every plug-in in the format of docs/finding-format.md. Five analyzers cover Python, Java and JavaScript/TypeScript, so each language has at least two code analyzers (list below).

Each analyzer runs in its own container with no network access. A plug-in that fails, times out or writes invalid SARIF is marked as such, and the other plug-ins in the scan still run.

Acceptance tests:

1. Scans of PyGoat, WebGoat and Juice Shop run every plug-in for the application's languages, and their findings reach the findings store in the format of docs/finding-format.md.
2. Each adapter has a test that converts a saved SARIF file from a real run of its tool, and compares every finding with values worked out by hand from that file with the mapping in docs/finding-format.md: rule, CWEs, file, lines, tool severity and fingerprint.
3. With the test plug-in from T2.1, runs that succeed, time out, crash, write invalid SARIF, scan no files, exit with 3 while there are files to scan, or try to reach the network each end with the status and reason that docs/interfaces.md gives for that case, and a second plug-in in the same scan still succeeds. For the network case, the test also checks that a listener on the host received nothing.
4. Every plug-in run records its image digest and the tool and rules versions it used.

Built in T2.1 and T2.2. Verified in T2.1 (tests 3 and 4) and T2.2 (tests 1 and 2).

### F2 Scan only repositories in scope

Sieve scans a repository only when it is in scope: the project's scope file lists it, or the person who scans it added it by its link on GitHub. It refuses any other repository before it clones anything or starts any container. Each entry of the scope file gives the reason we are allowed to scan the repository: it is our own code, a deliberately vulnerable application, source code that a bug bounty program lists in its scope, or public code at a commit with a published CVE, scanned for our evaluation. If a program has source code but doesn't list it in its scope, we don't test it.

The scope file lists public repositories only (requirement N4):

```toml
[[repository]]
url = "https://github.com/adeyosemanputra/pygoat"
reason = "OWASP PyGoat, a deliberately vulnerable application"

[[repository]]
url = "https://github.com/example-org/example-app"
reason = "Source code listed as an asset of the Example program: https://hackerone.com/example-org"
```

A person adds a repository with its link on the scan page or with `POST /scope`, and has to give the reason that they may scan it. The scan page offers the ones above, and `POST /scope` takes any text, as the scope file does. Only repositories on github.com can be added, and private ones can't be cloned. It counts for that person's account only (docs/database.md, Accounts), the rules below hold for it too, and its files may take 1 GB at most. The build step of the Java plug-in runs code of the project, such as the plug-ins in its pom.xml (docs/interfaces.md, Build step). Until now that was only code of repositories that we had put in the scope file, and with a link it can be any public Java repository.

Rules for URLs and commits:

- A URL must start with `https://` and have no user name or password, port, query or fragment. The same rules apply to the URL in a scan request.
- URLs are compared after normalizing them: the host in lowercase, without a trailing `/` or `.git`. An entry allows exactly one repository, so listing one repository of an owner doesn't allow the others.
- The scan service clones the URL written in the scope entry, not the one in the request. It clones without credentials, without following redirects and without submodules.
- The commit must be reachable from a branch or tag of the listed repository. GitHub serves a commit from any fork through the original repository's URL, so without this check, listing PyGoat would allow scanning code that anyone pushed to a fork of PyGoat. We checked this: a commit that exists only in a fork of PyGoat downloads through PyGoat's own URL.

Acceptance tests:

1. A scan of a repository that is not in the scope file, and that nobody added by its link, is refused through both the CLI and the REST API, with an error that names the repository and the scope file. Nothing is cloned and no container starts. One that someone else added is refused as well, and so is a link without a reason.
2. `https://github.com/adeyosemanputra/pygoat.git`, `https://GitHub.com/adeyosemanputra/pygoat/` and the URL in the example all match the PyGoat entry. Another repository of the same owner is refused, and so are `https://user:token@github.com/adeyosemanputra/pygoat` and `http://github.com/adeyosemanputra/pygoat`.
3. A scope file with an entry that has no `reason`, or whose URL breaks the rules above, is rejected when it is loaded, with an error that names the entry.
4. A private repository can't be scanned even when it is listed. The test clones with Git's credential helpers turned off and `GIT_TERMINAL_PROMPT=0`, as the scan service does, so it gives the same result on a developer's machine as in the worker: the clone fails and the scan ends with an error.
5. A scan of PyGoat at commit `0dc3c4f403bea36b83a03c7c07a7d676b939eab3`, which exists only in a fork of PyGoat, is refused before any container starts.

The one exception is the neutral copies of the two OWASP Benchmarks made by `python -m app.eval neutral` (docs/evaluation.md). They are local repositories that we don't publish, so they can't be in the scope file. Only `python -m app.store load-sarif` stores them, with a repository URL `eval:benchmark-java/<run>` or `eval:benchmark-python/<run>`. load-sarif checks every other URL against the scope file, and POST /scans, the CLI and the worker refuse eval: URLs, so nothing clones them and the tests above hold for every scan request. The copies are made from public code, so sending them to an LLM provider keeps N4.

Built in T2.4. Verified in T2.4. The stretch requirement S3 adds the scope imported from HackerOne.

### F3 Group duplicate findings

Sieve groups findings that describe the same issue, both across analyzers in one scan and across repeated scans of the same repository, and records why each group was formed.

Rules group findings first: the same file and nearby lines or the same function, and related CWEs such as CWE-77 and CWE-78. Text similarity groups the rest, and only the groups the rules can't decide go to the LLM. Findings from repeated scans are matched by their SARIF fingerprint, so a finding that was already reviewed is not shown again.

Acceptance tests:

1. A Semgrep finding and a Bandit finding on the same line of the same function, one tagged CWE-78 and the other CWE-77, end up in one group. Two findings from the same rule in different functions do not.
2. Every group records how it was formed: the rule that matched, the similarity score, or the LLM call that decided it.
3. Scanning the same commit of PyGoat a second time, after every finding of the first scan is reviewed, adds nothing to the review queue, and every finding from the second scan is matched to one from the first.
4. Evaluation: precision and recall of merges on the hand-labeled duplicate groups of PyGoat, WebGoat and Juice Shop, against DefectDojo's rule-based deduplication as the baseline. Target: at least 90% precision.

Built in T3.2. Verified in T3.2 (tests 1 to 3) and T6.4 (test 4).

### F4 Give every finding a verdict and a severity score

Every finding gets a verdict (true positive, false positive or unsure), the reasoning behind it, the code lines the reasoning relies on, and a CVSS v4.0 base score. The LLM chooses each base metric with a one-line justification, and Sieve computes the score from the resulting vector with FIRST's official algorithm. The LLM never chooses the score itself.

Acceptance tests:

1. After triage of a test scan, every finding has a verdict, reasoning, at least one cited line, a CVSS v4.0 vector, a score, and a justification for each of the 11 base metrics. Every cited line exists in the scanned file.
2. For a set of published vectors, Sieve's calculator gives the same scores as FIRST's CVSS v4.0 calculator.
3. Evaluation: on both the Java and Python versions of the OWASP Benchmark, triage removes at least 50% of the false positives and keeps at least 90% of the true positives.
4. Evaluation: on real CVEs with published vectors, we report the share of CVSS metrics that match and the score error, in the CVE's own CVSS version. For CVEs that only have a v3.1 vector, the agent also chooses v3.1 metrics. Target: the severity level (low, medium, high or critical) matches the published one for at least 70% of the CVEs.

Built in T3.3 and T3.4. Verified in T3.3 and T3.4 (tests 1 and 2) and T6.4 (tests 3 and 4).

### F5 Export only approved findings with approved report text

A finding is exported only after a person approves it on the review screen, with or without edits, and only with report text that a person approved. The report service checks both when it exports, so no client can get around the check, including the CLI and the evaluation harness.

Approval has two steps, because the LLM drafts the report after the finding is approved:

- A finding counts as approved when its latest review decision is approve.
- A report counts as approved when a person approved its current text. Drafting it again, or editing it, after that approval undoes the approval.

A report for a duplicate group covers the members whose latest review approves them, and can't be exported while any member has no review yet. A member that the reviewer rejects, for example because deduplication put it in the wrong group, is left out of the report and doesn't block it. A finding hidden because an earlier review applies to it (docs/finding-format.md) counts with that earlier decision.

Each review stores the reviewer, the time and the decision. When the reviewer edits a finding or its report, the AI's original text is kept next to the edited one.

Acceptance tests:

1. End-to-end test through the REST API: exporting a report for an unreviewed finding, a rejected finding, and a finding that was approved and later rejected each fails with an error, and no file is written.
2. Exporting a report whose finding is approved but whose text isn't fails. After a person approves the text it succeeds. After the text is drafted again or edited, it fails until the text is approved again.
3. A report for a duplicate group can't be exported while a member has no review. With one member rejected and the others approved, it can, and the rejected member is not in it.
4. Every exported report links to the reviews that approved the finding and the text, with the reviewer and time. For edited text, both the AI's text and the reviewer's text are stored.

Built in T4.1 and T5.2. Verified in T5.2.

### F6 Generate a complete report for every approved finding

For every approved finding, Sieve generates a report with a title, summary, impact, steps to reproduce, fix and references, including the CWE, and exports it as Markdown.

Acceptance tests:

1. For every approved finding in a test run, the exported report has all six parts, none of them empty, and its references include the finding's CWE.
2. A rejected or unreviewed finding gets no report (shared with F5).
3. Evaluation: team members who did not write a report rate it with a rubric, against reports we write by hand for the same findings.

Built in T4.1. Verified in T4.1 (tests 1 and 2) and T6.4 (test 3).

## Non-functional requirements

### N1 Cost

The API cost per finding stays within the budget we set after the pilot run in week 4, and every run has a budget limit it can't go over.

Acceptance tests:

1. Every LLM call is logged with its tokens and cost, and every run reports its total cost when it ends.
2. A run whose budget is lower than its cost stops when the next call would go over the limit, with a clear error, and its total cost stays within the limit.
3. The pilot triage on about 100 findings reports the cost per finding, which sets the budget. The final evaluation reports the cost per finding for both models and stays within that budget.

Built in T3.1. Verified in T3.1 (tests 1 and 2), T6.2 and T6.4 (test 3).

### N2 Speed

Triaging a finding with Sieve takes a person less time than triaging it by hand.

Acceptance test: on a sample of findings from PyGoat, WebGoat and Juice Shop, we compare the minutes per finding a team member needs to decide on the review screen with the minutes needed to triage the raw analyzer output by hand.

Verified in T6.4.

### N3 Auditability

Every AI decision is stored with the prompt, the response and the exact model version that produced it.

Acceptance tests:

1. Every verdict, every CVSS metric choice and every duplicate group decided by the LLM links to its calls in the LLM calls table, and each call stores its prompt, response, model version, tokens and cost.
2. A database check finds no verdict without a linked call.
3. For every verdict in the evaluation, its logged calls can be found and their prompts and responses shown.

Built in T3.1. Verified in T3.1 (tests 1 and 2) and T6.4 (test 3).

### N4 Security and privacy

Sieve sends only public code to outside APIs, passes code to the LLM as marked data and never as instructions, and keeps API keys out of the repository.

Acceptance tests:

1. A scan of a repository that is out of scope is refused (shared with F2), and the documentation of the scope file says it is for public code only.
2. The prompt builder puts code only inside the marked data block of a prompt template.
3. Findings in files with planted comments that tell an AI to dismiss them get the same verdict as without the comments, and the review screen flags those comments.
4. Analyzer containers have no network access, except the build step of the Java plug-in.
5. API keys are read only from environment variables or, when people connect their own, from the database, which has them only encrypted, and Gitleaks finds nothing when it scans the repository's full history in CI on every pull request.

Built in T1.3, T2.1, T3.1 and T5.1. Verified in T1.3 (test 5), T2.1 (test 4), T3.1 (test 2) and T6.4 (tests 1 and 3).

### N5 Extensibility

An analyzer, a model provider or a report format is added through its interface, without changing the core: the plug-in contract (docs/interfaces.md), the LLM provider interface and the report format interface (docs/class-diagrams.md).

Acceptance tests:

1. The evaluation runs five analyzers through the one plug-in contract and two hosted models through the one provider interface.
2. The pull request that adds the SpotBugs plug-in in week 5 changes only files in its plug-in directory, its adapter and the adapter's tests. The same holds for the pull request that adds the second model provider.
3. A team member who didn't write the runner adds a plug-in for an analyzer that isn't in Sieve yet, such as njsscan for JavaScript, by following the plug-in guide (T7.1), without help, and without changing files outside the new plug-in's directory, its adapter and the adapter's tests.
4. A second report format is added without changing the report service: the HackerOne format of S2, or, if that stretch goal isn't built, a plain text format written for this test.

Built in T2.1, T2.2, T3.1 and T4.1. Verified in T2.2 and T3.1 (test 2), T6.4 (test 1), T7.1 (test 3), and T4.1 or T4.2 (test 4).

### N6 Reproducibility

The whole system is installed and started with one Docker Compose command by following the documentation, and the same inputs give the same results. Every tool, rule set, dataset and target application is pinned to a version or commit (the list below), and every LLM call is logged with its exact model version (requirement N3).

Acceptance tests:

1. On a clean machine with only Docker and Git installed, a team member follows the installation guide, runs `docker compose up`, scans PyGoat, and sees its findings on the review screen.
2. Two scans of the same PyGoat commit with the same plug-in images give the same findings with the same fingerprints.
3. Running a finished evaluation run again from the response cache gives the same verdicts and scores, and makes no API calls.
4. Every `FROM` line in our Dockerfiles and every image in the Compose file names a version or a digest, never `latest` or no tag, and the Python and JavaScript dependencies are installed from committed lock files. A script in CI checks this.
5. Every tool, rule set, dataset and target application in the list below has a version or commit. Datasets that we build ourselves are pinned when they are created.

Built in T1.3, T2.1, T2.2 and T3.1. Verified in T2.2 (test 2), T1.3 (test 4), T6.4 (tests 3 and 5) and T7.3 (test 1).

### N7 Usability

A reviewer can decide on a finding from one screen that shows the verdict, the reasoning and the cited code.

Acceptance tests:

1. The finding screen shows, without opening another page: the code with the cited lines highlighted, the verdict and reasoning, the CVSS score with the justification of each metric, the analyzer's message, the flag for comments that look like instructions to an AI, and the approve, reject and edit actions. Checked against the mockups in D1.1.
2. Usability test: three to five students outside the team each review 20 findings, half on the review screen and half in the raw analyzer output. Which half comes first alternates between students, so that what they learn in the first half doesn't favour one side. We report the time per finding, the wrong decisions and the System Usability Scale (SUS) score. Target: less time per finding than with the raw output, and a SUS score of at least 68, the average score in published SUS studies.

Built in T5.1. Verified in T5.1 (test 1) and T6.4 (test 2).

## Stretch requirements

These are built only after the minimum viable product works end to end (M5.3, week 7).

| ID | Requirement | Acceptance test | Task |
|---|---|---|---|
| S1 | A PoC guide lists the steps to reproduce an approved finding, and a sandboxed check runs the PoC against a local Docker copy of the target and marks the finding as verified. | A PoC runs in the sandbox for at least one confirmed finding in each of PyGoat, WebGoat and Juice Shop. | T4.3 |
| S2 | Reports can be exported in HackerOne format (CVSS-based severity) and Bugcrowd format (VRT priority). | Both formats fill every field of the platforms' report forms. | T4.2 |
| S3 | A program's scope is imported through the HackerOne Hacker API, and Sieve refuses to report on assets outside it. | The scope check rejects every out-of-scope asset in our tests. | T5.3 |
| S4 | Submission is built and tested only against a mock platform server. | A test submission reaches the mock server, and no request goes to a real platform. | T5.4 |

## Status in the MVP

This is where each acceptance test stood on 2 Dec 2026, on main after #126, while milestone M5.3 was still open (#95). Some rows were updated later, with the PR that changed them: N7, test 1 on 10 Dec, after the run of M5.3 on `a62b592`, N5, test 4 and S2 with the report formats (#148), F4, test 3, N3, test 3, N4, test 3 and N6, test 3 with the evaluation of the check (#158), N4, test 3 again when the flag covered what the tools return (#161), F4, test 3 again with the new wording for secrets (#159), F4, test 4 and N6, test 5 with the CVE runs (#157, #160), and F3, test 4 and S1 in #162, after the deduplication runs (#142) and the PoC runs (#143), and S3 and S4 with the platform module (#132, #133), and F2, test 1 and N4, test 5 with the accounts (#174), and N5, test 1 and N6, test 2 on 23 Dec (#98). Met means a test or a recorded run shows it. Partly means part of it is shown, and the row says which part. Not yet means nothing shows it yet. Modules are under `backend/app` unless the path says otherwise, and tests are in `backend/tests`. The tests that need PostgreSQL or Docker run in CI (docs/ci.md).

| Test | Status | Built in | Verified by, or the issue that covers it |
|---|---|---|---|
| F1, 1 | met | the runner, `runner/` (#46), the adapters, `adapters/` (#53, #66, #67, #68, #70), and the scan service, `scan/service.py` (#71) | PyGoat, WebGoat and Juice Shop scanned through the CLI with every plug-in, and their findings in the findings store (docs/evaluation.md, Duplicate labels, The scans) |
| F1, 2 | met | `adapters/` (#53, #66, #67, #68, #70) | `test_adapters_semgrep.py`, `test_adapters_bandit.py`, `test_adapters_spotbugs.py`, `test_adapters_eslint.py` and `test_adapters_gitleaks.py`, each on a saved SARIF file of a real run in `tests/adapter_fixture` |
| F1, 3 | met | `runner/runner.py` (#46, #87) | `test_runner_docker.py` with the test plug-in in `tests/plugin_fixture`: `test_failures_keep_their_logs_and_the_other_plugins_still_run`, `test_timeout_stops_and_removes_the_container`, `test_missing_output_and_nothing_scanned` and `test_a_plugin_cannot_reach_the_network`, which checks the listener on the host |
| F1, 4 | met | `PluginRunner` (#46), which records the run in the `analyzer_runs` table through `PostgresRunStore` (#65) | `test_runner.py::test_success_records_versions_counts_and_paths`, `test_runner_docker.py::test_success_with_the_contract_flags` |
| F2, 1 | met | `scan/scope.py` and `ScanService.start_scan()` (#71), `POST /scans` from the scan page (#124), `scan/repositories.py` for the links (#174) | `test_api_start_scan.py::test_f2_1_a_repository_not_in_the_scope_file_is_refused_naming_it_and_the_file`, `test_f2_1_a_refused_scan_leaves_no_scan_and_no_job`, the two `test_f2_1` tests of `test_cli.py`, and for the links `test_repositories.py::test_a_repository_added_by_its_link_can_be_scanned_by_that_person_only`, `test_a_link_without_a_reason_is_refused` and `test_the_worker_checks_the_list_again_before_it_clones` |
| F2, 2 | met | `scan/scope.py` (#71) | `test_scan_scope.py::test_spellings_of_the_same_repository_match_its_entry`, `test_another_repository_of_the_same_owner_is_refused_naming_it_and_the_file`, `test_urls_that_break_the_rules_are_refused`, and the `test_f2_2` tests of `test_api_start_scan.py` |
| F2, 3 | met | `scan/scope.py` (#71) | `test_scan_scope.py::test_an_entry_without_a_reason_is_rejected_naming_it`, `test_an_entry_whose_url_breaks_the_rules_is_rejected_naming_it`, `test_api_start_scan.py::test_f2_3_a_scope_file_that_fails_to_load_refuses_every_scan_naming_the_entry` |
| F2, 4 | met | `scan/exporter.py` (#71) | `test_scan_service.py::test_f2_4_a_private_repository_cannot_be_cloned_even_when_listed` |
| F2, 5 | met | `scan/exporter.py` (#71) | `test_scan_service.py::test_f2_5_a_commit_that_exists_only_in_a_fork_is_refused_before_any_container` |
| F3, 1 | met | `RuleStep` in `dedup/rules.py` (#72), `TreeSitterFunctionLookup` in `context/functions.py` (#75, #90) | `test_dedup_rules.py::test_semgrep_and_bandit_on_one_line_of_one_function_are_one_group`, `test_one_rule_in_two_functions_is_not_grouped_even_on_close_lines`, `test_dedup_store.py::test_semgrep_and_bandit_on_one_line_of_one_function_in_the_store`, `test_context_functions.py::test_the_rule_step_groups_by_the_functions_it_finds` |
| F3, 2 | met | the `duplicate_groups` and `duplicate_group_llm_calls` tables (#65), written by `group_scan()` (#72) and the LLM step (#83) | `test_dedup_store.py::test_grouping_pygoat_saves_the_group_and_how_it_was_formed`, `test_an_llm_group_links_to_its_calls`, `test_dedup_rules.py::test_a_group_must_say_how_it_was_formed` |
| F3, 3 | met | `dedup/matching.py` (#72) | `test_dedup_matching.py::test_scanning_the_same_commit_twice_adds_nothing_to_the_queue`, which loads the PyGoat Semgrep fixture twice rather than running two full scans |
| F3, 4 | partly | `python -m app.eval grouping run` (#142) and `metrics dedup`, on the labeled groups (#104) | both models and DefectDojo 3.5.400 on the labeled scans of PyGoat, WebGoat and Juice Shop (docs/evaluation.md, Deduplication against DefectDojo). deepseek-flash and gpt-6-luna gave the same groups, with a merge precision of 0.942 on PyGoat, 0.905 on WebGoat's whole-scan estimate and 0.915 on the three apps without Juice Shop's library copies, where DefectDojo gives 0.955 at its defaults and 0.891 with path, line and CWE, at a recall of 0.073 and 0.315 against Sieve's 0.643. On the labels as drawn the target is not met: 0.867 on WebGoat's sample, 0.422 on Juice Shop and 0.559 on the three apps, though Sieve is still ahead of DefectDojo there, which gives 0.420 at a recall of 0.261 and 0.489 at 0.469, against Sieve's 0.696. |
| F4, 1 | met | `FalsePositiveCheck` (#105), `SeverityScore` (#107), the triage run (#106) | `test_triage_run.py::test_every_finding_gets_a_complete_verdict_with_real_cited_lines`, with scripted models. With deepseek-flash, all 257 items of a PyGoat scan got a saved verdict and severity (docs/evaluation.md, Triage of a PyGoat scan). |
| F4, 2 | met | `cvss.py` (#81), used by the score step since #107 | `test_cvss.py::test_scores_match_the_calculator`, `test_v31_scores_match_the_calculator_with_the_same_levels` |
| F4, 3 | met | the triage run (#106, #107, #110, #117) | both models on both Benchmarks. deepseek-flash removes 0.880 of the false positives and keeps all true positives on the Python Benchmark, and 0.926 and 0.988 on the Java Benchmark. gpt-6-luna removes 0.812 and keeps all, and 0.728 and 0.953 (docs/evaluation.md, Triage of the Python Benchmark, Triage of the Java Benchmark, Triage of both Benchmarks with gpt-6-luna). A repeat of the Python runs leaves the same number of false positives with deepseek-flash, and 3 more with gpt-6-luna (Run-to-run variation of the check). With the prompt's new wording for secrets (#159) both targets hold again on the Python Benchmark: deepseek-flash removes 0.897 and keeps all, gpt-6-luna removes 0.855 and keeps 0.992. The Java Benchmark was not run again with it. On the labeled Juice Shop sample, which the test doesn't cover, deepseek-flash kept only 0.37 of the true positives, because it dismissed secrets in test code, and keeps 0.96 to 1.0 with the new wording (The new wording for secrets). |
| F4, 4 | partly | v3.1 metrics with `--cvss-v31` (#107), `python -m app.eval cves` (#50), `severity` and `advisory-cves` (#99) | the matched metrics and the score error are reported for both models on CWE-Bench-Java, on a second set of 108 CVEs and on 9 recent CVEs (docs/evaluation.md, CVEs for the severity check). The target of 0.7 is not met: on the CVEs kept out of development, the level agreement is 0.60 for both models on the test half, and 0.54 and 0.52 on the second set. The 9 recent CVEs are too few to add to this. As the baseline, Semgrep's own severity exists for 2 of the 226 cases, both in CWE-Bench-Java (Severity baseline). |
| F5, 1 | met | the report service, `reports/` (#76, #77, #86), the report endpoints (#112), the worker's triage after a scan (#109) | `test_api_reports.py::test_an_unreviewed_or_rejected_finding_gets_no_report`, `test_a_finding_rejected_after_its_approval_cant_be_exported`, `test_e2e_scan_to_report.py::test_no_file_is_written_without_an_approval_that_still_holds` |
| F5, 2 | met | `reports/service.py` (#76), the `report_texts` table (#65), written by `PostgresReportStore` (#77) | `test_api_reports.py::test_only_approved_text_is_exported`, and the `test_f5_test_2` test of `test_reports_service.py` |
| F5, 3 | met | `reports/service.py` (#76, #86) | `test_api_reports.py::test_a_groups_report_waits_for_every_member_and_leaves_rejected_ones_out`, and the `test_f5_test_3` test of `test_reports_service.py` |
| F5, 4 | met | the `report_findings` and `report_texts` tables (#65), written by `PostgresReportStore` (#77) | `test_api_reports.py::test_an_export_links_to_its_reviews_and_keeps_both_texts` |
| F6, 1 | met | `ReportService.draft()` and `problems()` in `reports/models.py` (#76) | `test_reports_service.py::test_a_draft_has_the_six_parts_the_findings_severity_and_the_call_that_wrote_it`, `test_f6_test_1_export_refuses_text_without_the_cwe_entry_of_a_cwe_added_since`, `test_api_reports.py::test_a_report_goes_from_draft_to_markdown`, with scripted models |
| F6, 2 | met | `ReportService.draft()` (#76), `ReportJobs.queue_draft()` (#112) | `test_reports_service.py::test_a_finding_that_isnt_approved_gets_no_report_and_no_call`, `test_api_reports.py::test_an_unreviewed_or_rejected_finding_gets_no_report` |
| F6, 3 | not yet | | #101, with the ratings in #99. One team member rates instead of two, so the test will be partly met at most. |
| N1, 1 | met | `LLMClient` and `PostgresCallStore` (#34), `triage_runs.cost_usd` (#65), written by the triage run (#106) | `test_llm_client.py::test_a_call_is_logged_with_its_prompt_response_model_tokens_and_cost`, `test_llm_postgres.py::test_a_recorded_call_is_stored_with_tokens_and_exact_cost`, `test_triage_run.py::test_every_call_of_the_run_is_charged_to_it` |
| N1, 2 | met | `Budget` (#34), the `stopped_at_budget` status of `triage_runs` (#65), set by the triage run (#106) | `test_llm_client.py::test_the_run_stops_when_the_next_call_would_go_over_the_budget`, `test_llm_budget.py`, `test_triage_run.py::test_a_run_stops_at_its_budget_and_the_next_run_goes_on` |
| N1, 3 | partly | the limit of every triage run the worker queues (#109), US$0.02 per finding until 23 Dec 2026 and US$0.20 since | the pilot set the budget (docs/evaluation.md, Pilot triage, Budget per finding), and the triage of PyGoat and of both Benchmarks with deepseek-flash stayed within it. The cost of both models in the final runs: #102. |
| N2 | not yet | | #102 |
| N3, 1 | met | the `llm_calls` table (#34, a migration since #65), the `duplicate_group_llm_calls` and `verdict_llm_calls` tables (#65), written by the LLM step (#83) and `save_verdict()` (#107) | `test_triage_run.py::test_every_verdict_links_to_the_calls_behind_it`, `test_dedup_store.py::test_an_llm_group_links_to_its_calls`, `test_dedup_llm.py::test_an_llm_group_that_joins_another_keeps_every_call` |
| N3, 2 | met | `save_verdict()` in `triage/run.py` (#107) | `test_triage_run.py::test_every_verdict_links_to_the_calls_behind_it`, `test_a_verdict_and_its_links_are_saved_together` |
| N3, 3 | met | `verdict_llm_calls` and `llm_calls`, written by the triage run (#106, #107), `calls.jsonl` of `python -m app.eval severity` (#99) | none of the 21,335 verdicts of the evaluation runs, in the main database and the 13 kept databases of the other runs, is without its linked calls, and every call has its prompt, response and model version, with the query that shows them (docs/evaluation.md, A finished run again, from the cache) |
| N4, 1 | met | the scope check (#71), `scope/scope.toml` | `test_scan_scope.py::test_the_committed_scope_file_says_public_code_only` and the F2 tests above. #100 checks it again in T6.4. |
| N4, 2 | met | `PromptTemplate.render()` in `llm/templates.py` (#34) | `test_llm_templates.py::test_values_and_code_stay_inside_the_data_block`, `test_scanned_code_cannot_close_the_block_early`, `test_reports_service.py::test_scanned_code_reaches_the_model_only_inside_the_data_block` |
| N4, 3 | partly | `context/injection.py` (#84), also for what the tools return (#161), the flag on the review screen (#82, #120, #161) | the flag and the prompt: `test_context_injection.py`, `test_triage_check.py::test_a_planted_comment_is_flagged_and_reaches_the_model_only_as_data`, `test_a_planted_comment_that_a_tool_returns_is_flagged_too`, with a scripted model. With both models, on PyGoat with 146 planted comments (`python -m app.eval plant`, #99): the comments change about as many verdicts as a second run of the same code, and fewer to false positive, 9 against 13 and 3 against 8, so they dismiss nothing, but not every finding gets the same verdict, as the test words it. Every verdict whose logged calls hold a planted comment is flagged, in the item's code or in what a tool returned, and the review screen marks the rows and lines (docs/evaluation.md, Planted comments). |
| N4, 4 | met | the runner's container flags (#46), `maven-proxy` (#69) | `test_runner_docker.py::test_a_plugin_cannot_reach_the_network`, `test_a_build_step_reaches_no_host_but_maven_central`, `test_a_build_step_cannot_reach_the_docker_host` |
| N4, 5 | met | the providers (#34, #35, #36), `llm/keys.py` (#174), the Gitleaks job in `.github/workflows/ci.yml` (#38) | `test_llm_client.py::test_a_provider_is_set_up_only_when_its_api_key_is_set`, `test_llm_anthropic.py::test_the_key_comes_only_from_the_environment`, `test_llm_keys.py::test_only_the_workers_secret_opens_it_and_only_for_its_account`, and the Secret scan job on every pull request (docs/ci.md) |
| N5, 1 | met | five plug-ins through one contract (#46, #53, #66, #67, #68, #70), providers through one interface (#34, #35, #36) | the five plug-ins ran through the contract in the scans of F1, 1 and in the end-to-end runs. deepseek-flash and gpt-6-luna, each through its `LLMProvider`, ran on both Benchmarks, the labeled Juice Shop sample, the CVEs, the planted comments and the grouping of the labeled scans (docs/evaluation.md). |
| N5, 2 | met | #70, #35 | #70 changed only `plugins/spotbugs/`, `adapters/spotbugs.py`, its test and its fixtures. #35, the second provider, changed `llm/openai_provider.py`, its test, `llm/models.json`, `requirements.txt` and docs/llm-provider.md, and no core module. |
| N5, 3 | not yet | | the plug-in guide is #137, and the test follows it in T7.1 |
| N5, 4 | met | `ReportFormat` in `reports/formats.py` (#76) | `test_reports_service.py::test_a_second_format_needs_no_change_to_the_service`, with a plain text format. The HackerOne format of S2 (#130) is one more class in `reports/formats.py`, and the commit that adds it touches no other module of the service. Before it, #130 changed the store so that a report can be exported once per format, which any second format needs. |
| N6, 1 | not yet | the Compose project (#31 and later) | the installation guide and its run on a clean machine: #137 |
| N6, 2 | met | the fingerprints, `adapters/fingerprint.py` (#53) | two full scans of PyGoat in a row, with the same images, gave the same 293 findings, equal in every field we compared, the fingerprint among them (docs/evaluation.md, Two scans of the same commit). The ESLint image, run again on the Juice Shop commit, gave the fingerprints of all 1,540 ESLint findings of the scan (docs/evaluation.md, Duplicate labels). |
| N6, 3 | met | the response cache in `PostgresCallStore` (#34) | `test_triage_run.py::test_another_scan_of_the_same_code_is_answered_from_the_cache`, with scripted models. The Python Benchmark runs of both models again, from the cache: no API call, and every finding with the same verdict, reasoning and CVSS vector. The Java run of gpt-6-luna again: the same for everything the first run decided, and 68 calls for the 21 answers that were empty the first time, which the cache doesn't keep (docs/evaluation.md, A finished run again, from the cache). |
| N6, 4 | met | `scripts/check_pins.py` (#38) | the Version pins job on every pull request (docs/ci.md) |
| N6, 5 | met | the tables below, `eval/sources.toml` (#47), the scan records of the labels (#103, #104), the CVE lists with each CVE's vulnerable commit (#50, #99) | every row of the tables has its version or commit. The CVEs are in `eval/cves.csv`, `eval/data/advisory-cves/cves.csv` and `eval/data/recent-cves/cves.csv`, with the day each vector was read from the NVD. |
| N7, 1 | met | the review queue and finding detail (#82, #120), the triage run after each scan (#109) | `test_e2e_scan_to_report.py::test_a_scan_goes_on_its_own_from_triage_to_an_exported_report` checks the verdict, the score and the 11 justifications through the API, with scripted models. On 10 Dec, on main at `a62b592`, a PyGoat scan started from the scan page was triaged by the worker with deepseek-flash, and the finding detail of B201 in `challenge/labs/bopla_lab/app.py` showed the verdict, the reasoning, the cited lines, the 9.3 score and the 11 metric reasons from that run (#95). The rest of the test is on the same screen too, against the design review's mockups in docs/ui/: the analyzer's message in the Analyzer section, the banner and marks for lines that read like an instruction to an AI (`injection_lines`, #82), and the Approve, Reject and Edit actions with their keys, as frontend/screenshots/finding-detail.png shows against a mock API (docs/ui-mockups.md). |
| N7, 2 | partly | `python -m app.eval usability` (#113), docs/usability-test.md | four volunteers on 17 Dec 2026: a mean SUS of 73.75, and less time on the review screen than in the raw output (docs/evaluation.md, Review time and usability). Only the totals of the times and the wrong decisions were kept, not each finding: #102. |
| S1 | met | the PoC service and sandbox, `poc/` (#143) | one SQL injection PoC each for PyGoat, WebGoat and Juice Shop, written for a finding of each app's evaluation scan, ended verified in the sandbox (docs/poc.md, The runs for S1). `test_poc_docker.py::test_a_poc_that_works_is_verified_and_nothing_reaches_outside`, `test_poc_examples.py::test_each_runs_on_the_target_of_its_finding` |
| S2 | met | `HackerOneFormat` and `BugcrowdFormat` in `reports/formats.py`, the VRT table `reports/vrt.py` (#130) | `test_reports_format.py`, `test_reports_service.py::test_hackerone_is_exported_after_the_same_approvals_as_markdown` and `test_bugcrowd_is_exported_after_the_same_approvals_as_markdown`, `test_api_reports.py::test_a_report_is_exported_once_in_each_format` |
| S3 | met | `platform/hackerone.py`, `platform/scope.py` and `python -m app.platform` (#132) | `test_platform_scope.py::test_the_scope_check_rejects_every_out_of_scope_asset`, `test_an_out_of_scope_listing_in_any_form_wins_over_the_wildcard` and `test_a_report_on_an_asset_outside_the_scope_is_refused_naming_it`, on saved Hacker API answers in `tests/platform_fixture` (docs/platform.md) |
| S4 | met | `platform/mock_server.py`, `platform/submit.py`, the `mock-platform` service of `docker-compose.yml` and `python -m app.platform submit` (#133) | `test_platform_submit.py::test_a_test_submission_reaches_the_mock_server` and `test_no_request_goes_to_a_real_platform`, `test_platform_mock_server.py` (docs/platform.md) |

## Analyzers, datasets and target applications

These versions stay fixed from the baseline run in week 4 to the final evaluation in week 9, so that results can be compared. A version changes only through a pull request that updates this table and says why. Versions were checked on 6 Nov 2026.

### Analyzers

| Analyzer | Languages | Version we pin | Rules | How it writes SARIF |
|---|---|---|---|---|
| Semgrep CE | Python, Java, JavaScript/TypeScript | 1.183.0 | semgrep-rules at commit `16b9e6d` (21 Oct 2026), the `security` folders only | `--sarif` |
| Bandit | Python | 1.9.4 | built in | `-f sarif`, with the `bandit[sarif]` extra |
| SpotBugs with Find Security Bugs | Java | SpotBugs 4.10.5, Find Security Bugs 1.14.0, and Maven 3.9.16 for the build step | built in, security patterns only, without the seven endpoint patterns such as SPRING_ENDPOINT | `-sarif` |
| ESLint with eslint-plugin-security | JavaScript/TypeScript | ESLint 10.14.0, eslint-plugin-security 4.2.1, typescript-eslint 8.72.1, TypeScript 6.0.3 | the plug-in's recommended set | the `@microsoft/eslint-formatter-sarif` 3.1.0 formatter |
| Gitleaks | secrets in any file | 8.30.1 | built in | `--report-format sarif`, run with `--redact` |

Notes:

- We tested Semgrep 1.183.0 with these rules on PyGoat (docs/finding-format.md). Semgrep 1.184.0 came out on 5 Nov 2026, but we keep the version we tested.
- SpotBugs analyzes compiled code, so the Java plug-in's build step needs JDK 25 and Maven: WebGoat v2026.5 requires Java 25. Find Security Bugs 1.14.0 is from June 2025, so we checked that it loads in SpotBugs 4.10.5 and reports findings on classes compiled for Java 25.
- `@microsoft/eslint-formatter-sarif` was written for older ESLint versions. We checked that it works with ESLint 10.14.0 and a flat configuration file.
- typescript-eslint 8.72.1 supports TypeScript versions below 6.1, so TypeScript is pinned to 6.0.3, not the current 7.0.2.
- The base images of the plug-ins and services, such as the JDK, Maven, Node.js, Python and PostgreSQL images, are pinned by version in the Dockerfiles and the Compose file (requirement N6, test 4).
- Gitleaks scans the files of the checked-out commit, not the Git history, because we report on that commit.
- The semgrep-rules repository has its own license, the Semgrep Rules License. We use the rules only inside our own setup and don't publish the plug-in image.

### Datasets

| Dataset | Version we pin | What it contains | Used for |
|---|---|---|---|
| OWASP Benchmark for Java | 1.2, commit `0119da4` | 2,740 test cases in 11 categories, 1,415 of them real vulnerabilities (`expectedresults-1.2.csv`) | false-positive check, Java |
| OWASP Benchmark for Python | 0.1, commit `f129148` | 1,230 test cases in 14 categories, 452 of them real vulnerabilities (`expectedresults-0.1.csv`) | false-positive check, Python |
| CWE-Bench-Java | commit `afe0ebd` | real Java vulnerabilities with known vulnerable locations, from the IRIS paper. We take the published CVSS vectors from the NVD. | severity |
| Second set of CVEs | picked on 8 Dec 2026, `backend/app/eval/data/advisory-cves/`, each CVE at its vulnerable commit | 108 CVEs from GitHub's reviewed advisories that are not in CWE-Bench-Java, with the methods their fix changed and the published CVSS vector | severity, on CVEs kept out of development |
| Recent CVEs | picked on 14 Dec 2026, `backend/app/eval/data/recent-cves/`, each CVE at its vulnerable commit | 9 CVEs that the NVD published after the training cutoff of both models, with the methods their fix changed and the published CVSS vector | severity on CVEs published after both cutoffs |
| Labeled duplicate groups | made in T6.3, `backend/app/eval/data/dedup/`, with the record of each scan beside its labels | duplicates in the combined analyzer output for PyGoat, WebGoat and Juice Shop, labeled by hand | deduplication |
| Labeled Juice Shop sample | made in T6.3, `backend/app/eval/data/juice-shop-labels.csv`, with the scan's commit and the tool versions in each row | about 100 Juice Shop findings labeled as true or false positives, using its documented list of vulnerabilities | false-positive check, JavaScript/TypeScript |

### Target applications

| Application | Language | Version we pin |
|---|---|---|
| OWASP PyGoat | Python | commit `2aa4cc1` (1 Nov 2026), after release v3.0.0 |
| OWASP WebGoat | Java | v2026.5, needs Java 25 |
| OWASP Juice Shop | JavaScript/TypeScript | v20.3.0, needs Node.js 22 to 26 |

We scan these applications' source code and run them only as local Docker copies, for the PoC check (S1).

## Out of scope

- Confidential code, such as a paid review of a client's private repository. Sending it to hosted LLM APIs would expose it, and we have no compute for self-hosted models. The provider interface keeps that option open for later.
- Self-hosted models.
- Automatic submission to real bug bounty programs. A person approves every finding, and submission is tested only against a mock server (S4).
- Testing live systems. PoC code runs only against local copies of the target.
