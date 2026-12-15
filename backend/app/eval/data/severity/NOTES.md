# T6.4 (#99): severity with the second score prompt (F4, test 4)

This is the log of the runs behind docs/evaluation.md, Held-out results after the changes and A second set of CVEs, in the order things happened. Each decision is written here before the run it is about. The paths are those of `eval-data/severity-v2/` on the machine that made the runs, and the results files of the final setup are beside this file.

The first run (eval-data/severity, prompt triage_severity 1) gave level agreement 0.61 (deepseek-flash) and 0.54 (gpt-6-luna), below the target of 0.7. This folder holds the runs of the second prompt, written to fix the faults that the first run's misses showed, and checked on CVEs that weren't used to write it.

## Split

- Made before any CVE was looked at one by one, by eval-data/severity/split/make_split.py: the 110 scorable CVEs, stratified by CWE, sorted within each CWE by sha256 of "sieve-severity-split:" + the CVE ID and dealt alternately to dev and test.
- dev.csv: 57 CVEs (CWE-22 25, CWE-78 7, CWE-79 15, CWE-94 10), sha256 234bab0f3566aa5a2d8a0ed54ac387330078aafbbd5fba88c2c7be8faa7898e5.
- test.csv: 53 CVEs (CWE-22 24, CWE-78 6, CWE-79 14, CWE-94 9), sha256 daa76d95585ee1207ebe370cfa7ad0bfc9ea2830af00ddc0c6a6f9e03b004f05.
- The first prompt's level agreement on each half: deepseek-flash dev 0.60 (32 of 53), test 0.62 (31 of 50); gpt-6-luna dev 0.53 (30 of 57), test 0.55 (29 of 53).
- Only the dev misses were read. The test half is run once, with the final prompt.
- CVE-2023-45277 (dev) and CVE-2023-45278 (test) have the same item: the same four methods of Yamcs' FileSystemBucket.java at the same commit. The test one's published vector wasn't looked at.

## What the dev misses showed

Per model, of the first prompt's dev misses (25 for deepseek-flash, 27 for gpt-6-luna):

- No impact at all, a score of 0.0, after a false-positive verdict, against the prompt's own rule to score the issue as if real: 2 and 3.
- Cross-site scripting scored C:H or I:H, where FIRST's examples score a script in the victim's browser C:L/I:L with scope changed: 2 and 3.
- AV:L or PR:H because the flagged lines of a library or framework don't read a request themselves, where the CVSS User Guide says to score a library for the reasonable worst case, with data from the network: 3 and 6.
- The usual impact of the CWE rather than the effect that the code shows, such as C:H/I:H/A:H for a "shutdown" command that only stops the process (CVE-2014-3576): 1 and 1.
- No verdict from the check, so no score (deepseek-flash only): 4. The replies were DSML tool calls that couldn't be read, or thinking cut off at max_tokens.
- The rest are judgment calls where the code doesn't decide between the published vector and the model's, such as a read-only static file handler published C:H/I:H/A:H (CVE-2018-12542) or a file read published I:H (CVE-2020-5405).

## Second prompt

backend/app/llm/prompts/triage_severity.md on branch 99-severity-guidance. Each new rule comes from the CVSS documents, not from the CVEs: the base score's reasonable worst case (v3.1 and v4.0 specification), scoring libraries (v3.1 User Guide 3.7, v4.0 User Guide 3.9), impact as the reasonable final outcome (specification, impact metrics), and cross-site scripting (v3.1 examples, WordPress and Cantemo; v4.0 example CVE-2022-21830). It also says that a real weakness has some impact.

## Runs

Every run replays both first-run call logs with --replay, so the verdicts are the first run's and only the score step's answers are new.

### Prompt 2 (template a75e16ac9984), dev

- Command, from backend/ on 99-severity-guidance at 4f589ff with the prompt uncommitted: `python -m app.eval severity --model deepseek-flash --model gpt-6-luna --budget 1.00 --workers 8 --cves ../eval-data/severity/split/dev.csv --dir ../eval-data/severity-v2/dev --replay ../eval-data/severity/deepseek-flash/calls.jsonl --replay ../eval-data/severity/gpt-6-luna/calls.jsonl`, 17:28 to 17:34Z. Every score call used template a75e16ac9984. deepseek-flash's check asked 4 calls again, ones cut off at max_tokens in the first run, which aren't cached.
- deepseek-flash: level agreement 0.64 (34 of 53, 4 without a verdict), from 0.60; mean score error 0.79, from 1.15; metrics matched 0.86, from 0.84. 8 CVEs gained, 6 lost. US$0.125 for the score calls.
- gpt-6-luna: 0.63 (36 of 57), from 0.53; mean score error 1.02, from 1.60; metrics matched 0.84, from 0.80. 13 gained, 7 lost. US$0.043.
- No 0.0 scores any more. Levels now go too high more often than too low (13 and 6, 14 and 7).
- Lost by two of its rules. "PR is L or H only when the code shows the account" was this prompt's own wording, not the CVSS documents': it moved three Jenkins plugins that need a Jenkins account checked by Jenkins itself, published PR:L, to PR:N (CVE-2020-2261, CVE-2022-25173, CVE-2022-25174). "When the code shows what the attack does, score that rather than what the weakness usually allows" let a false-positive review's reading decide the impact: deepseek-flash scored the code injection CVE-2018-1260 as header injection, C:L/I:L/A:N instead of all high. gpt-6-luna read "can be confident of reaching" as a reason for C:L on file reads (CVE-2019-0225).

### Prompt 3, dev

The PR rule now asks for the account the project as usually deployed needs, also when the login is checked outside the shown code, and the impact rule only names the reasonable final outcome, without "confident" and without the narrowing clause. Run in ../severity-v3/dev, replaying the prompt 2 dev logs too, so deepseek-flash's 4 asked-again check answers stay the same.

Results, 17:34:45 to 17:41:53Z, template f7b959203a7f:

- deepseek-flash: level agreement 0.67 (35 of 52; 35 of 57 of all), mean score error 0.82, metrics matched 0.88, level steps {-2: 2, -1: 6, 0: 35, 1: 7, 2: 2}. 5 without a prediction: 3 checks with no usable answer (CVE-2022-28367, CVE-2023-49109, CVE-2023-45277) and 2 score answers cut off at 16,000 tokens (CVE-2022-22932, CVE-2023-41044). US$0.128.
- gpt-6-luna: 0.75 (43 of 57), mean score error 0.69, metrics matched 0.84. US$0.047.
- Run-to-run noise is about the size of the gains: the first prompt run again on dev (../severity-v2/repeat-v1) went from 0.60 to 0.56 for deepseek-flash (5 CVEs gained, 8 lost) and stayed at 0.53 for gpt-6-luna (5 gained, 5 lost).

## Votes over samples

The same prompt flips about 10 of 57 levels from one run to the next, so the score step can now ask each model k times and take each metric's most common value (SeverityScore samples, --samples). Sample 0 has the cache key of a single call, so a run with 5 samples holds the one-sample answers, and each sample is an independent one-sample run (scripts/samples.py reads them per sample from calls.jsonl).

Decision rule, written before the 5-sample dev results: the test half runs with 5 samples if the dev vote over 5 samples is right, of all 57, at least as often as the mean of the five one-sample runs for both models; otherwise with 1 sample. Either way the test run asks 5 samples, and the report gives the one-sample result from the same answers too.

## Check parser

The 3 checks without a usable answer on dev are deepseek-flash replies Sieve couldn't read, not wrong answers: cited line numbers written as strings ("403", CVE-2022-28367), and DSML calls without the opening calls tag (CVE-2023-49109) or with a closing invoke tag without its name (CVE-2023-45277). FalsePositiveCheck now reads all three. Of the 485 different check replies in all the logged runs, 476 parse as before, 9 are now read, and none is lost. The final dev and test runs use the new parser.

### 5 samples on dev (../severity-v3/dev-s5)

Template f7b959203a7f, old check parser, per-metric vote, 17:50:14 to 18:05:18Z, replaying the first-run logs and the prompt 3 dev logs, so sample 0 is the prompt 3 dev run's answer except where that was cut off. deepseek-flash US$0.606, gpt-6-luna US$0.146 for the 4 new samples.

Each sample read as its own one-sample run, right of all 57:

- deepseek-flash: 0.614, 0.614, 0.561, 0.632, 0.596, mean 0.604, sd 0.027 (of predicted 0.67, 0.69, 0.63, 0.68, 0.68).
- gpt-6-luna: 0.754, 0.667, 0.579, 0.667, 0.579, mean 0.649, sd 0.073. The prompt 3 dev run's 0.75 was its luckiest draw.

Votes over the 5 samples, right of all 57: per-metric vote 0.667 and 0.614; the answer with the median score 0.667 and 0.632; the most common level 0.667 and 0.649. Pooling both models' 10 samples (not a configuration Sieve has, and each model's samples follow its own verdict): 0.632, 0.719 and 0.667. Nine variants on one dev half, so the best of them is biased upward.

The per-metric vote failed the decision rule above for gpt-6-luna (0.614 against 0.649). It goes too high (level steps +1: 13 for gpt-6-luna) because it combines answers that disagree: C:H/I:N, C:N/I:H and C:H/I:H vote for C:H/I:H, above two of the three. Decided on dev, before any test run: the vote takes the most common level, the earliest answer's on a tie, and keeps that answer's whole vector. F4 counts exact level matches, and the most common level is the best guess for that, apart from the data; it also keeps one answer's justifications together. It passes the rule: 0.667 against 0.604 and 0.649 against 0.649. Final setup for test: prompt 3, the new check parser, 5 samples, most-common-level vote.

Systematic dev misses, wrong in 8 or more of the 10 samples (10 CVEs), are mostly cases where the code shown can't decide or the published vector is open to question: a read-only static file handler published C:H/I:H/A:H (CVE-2018-12542), config handlers whose CVE is a file read (CVE-2019-17572), a read published I:H with UI:R (CVE-2020-5405), XWiki cross-site scripting published critical because an administrator can run code (CVE-2023-29528, CVE-2023-37908), libraries published AV:L/PR:H or PR:L against the CVSS User Guide's library rule (CVE-2021-4178, CVE-2020-26217), and Spring Boot Admin published PR:N because it has no login by default (CVE-2022-46166). No prompt change was made for these.

### Final setup on dev (../severity-v3/dev-final)

Code as committed in e9342eb (prompt a881c10, vote 058aa80, check parser e9342eb), 5 samples, replaying the first-run, prompt 2, prompt 3 and 5-sample dev logs, 18:06 to 18:17:53Z. New calls only where the new parser changed a check conversation: deepseek-flash US$0.161, gpt-6-luna nothing.

- deepseek-flash: all 57 CVEs predicted. Vote right on 40 of 57 (0.702, 95% CI 0.57 to 0.80). One-sample runs 0.649, 0.684, 0.632, 0.684, 0.667, mean 0.663, sd 0.023. Mean score error 0.75, metrics matched 0.88, level steps {-2: 2, -1: 5, 0: 40, 1: 9, 2: 1}.
- gpt-6-luna: vote right on 37 of 57 (0.649, 95% CI 0.52 to 0.76), equal to the mean of its one-sample runs (sd 0.073). Mean score error 0.82, metrics matched 0.84.

Written before the test run: the test half is scored once with this setup, both models, 5 samples, replaying only the first-run logs (their check answers for the test CVEs), so no dev answer is reused. The result for F4 is each model's vote, right of all 53, with the one-sample results from the same answers beside it.

## How often two published scores agree

The NVD records of the 110 CVEs, fetched on 8 Dec 2026 into ../severity/nvd-raw/ (scripts/nvd_sources.py), hold a second CVSS 3.x vector beside the NVD's own for 52 of them, from GitHub (22), CISA's ADP (20), Red Hat (4), Apache, Snyk (2 each), Mend and VulDB (1 each). The two levels agree for 36 of the 52 (0.69), and the base metrics for 0.85 (scripts/nvd_vs_cna.py). By half: dev 22 of 27 (0.81), test 14 of 25 (0.56). Looked at while the test run was going, before its results; nothing was changed because of it.

Commit hashes: the vote commit's message was reworded after the test run, which changed the hashes of the commits after it. The tested code, e9342eb, has the same tree as f06e5fe on 99-severity-guidance. The docs name the template version, f7b959203a7f, instead of a hash, since the squash merge changes the hashes again.

## Test half, scored once (../severity-v3/test)

18:18:22 to 18:33:31Z, final setup, replaying only the first-run logs. deepseek-flash US$0.736 (US$0.0139 per CVE, mean 108 s), gpt-6-luna US$0.186 (US$0.0035, 49 s). All 53 CVEs predicted by both.

- deepseek-flash: vote right on 32 of 53 (0.604, 95% CI 0.47 to 0.72). One-sample runs 0.623, 0.585, 0.528, 0.528, 0.623, mean 0.577, sd 0.047. First run on the same CVEs 31 of 53. Metrics matched 0.84, mean score error 1.00, level steps {-2: 4, -1: 8, 0: 32, 1: 8, 2: 1}.
- gpt-6-luna: vote right on 32 of 53 (0.604, 95% CI 0.47 to 0.72). One-sample runs 0.604, 0.660, 0.585, 0.642, 0.547, mean 0.608, sd 0.045. First run 29 of 53. Metrics matched 0.84, mean score error 1.08, level steps {-2: 3, -1: 6, 0: 32, 1: 8, 2: 4}.
- By CWE, both models: CWE-22 6 of 24; CWE-78 6 and 5 of 6; CWE-79 12 of 14; CWE-94 8 and 9 of 9. Outside CWE-22, 26 of 29 for both.
- The test half's path traversals are published more often as writes and critical (CIA critical 5, I medium 4, I high 3, IA critical 2) than the dev half's (C high 10 of 25).

The target of 0.7 is not met on held-out CVEs. The test half is now used: any further change needs CVEs no run has seen to be measured.

## After the test half (8 Dec 2026, from 21:40)

The test half is used, so all 110 CVEs are development data from here on. A change can only be measured on CVEs no run has seen.

### A fresh set of CVEs (../severity-fresh)

Built by `../severity-fresh/scripts/build.py` from GitHub's reviewed Maven advisories (fetched 8 Dec 2026 into `../severity-fresh/ghsa/`), by a rule written before any model saw them, in the script's docstring: same four CWEs, not in CWE-Bench-Java, not a recent CVE, hash order per CWE (`sieve-severity-fresh:` + ID), the same CWE counts as the 110 (49/29/19/13), a GitHub fix commit with changed Java methods outside tests, a repository under 3,000,000 KB, and an NVD vector picked as for CWE-Bench-Java. The vulnerable commit is the fix commit's (first) parent, and the locations are the changed methods with their lines in it. One rule was fixed before anything ran on the set: GitHub has no NVD date for some older CVEs, which were skipped at first, so the NVD record's own date decides when GitHub's is missing. The extraction was checked on 10 CWE-Bench-Java CVEs: same methods for 7; for 3, CWE-Bench-Java lists methods ours doesn't (one was the fix's merge commit, now handled by diffing against the first parent).

### Upper bound with the NVD description (with-description/)

Each CVE's first score question of dev-final and test was asked again with one more value, the NVD's English description, which is what the NVD's analysts score from. One answer per CVE, US$0.17 and US$0.04.

- deepseek-flash: 73 of 110 (0.664), 7 without a usable answer, so 73 of 103 answered (0.709). CWE-22 21 of 49.
- gpt-6-luna: 73 of 110 (0.664). CWE-22 19 of 49.
- One answer without the description averages about 0.59 and 0.63. So knowing what the analysts knew adds only a few CVEs, and path traversal stays at about 20 of 49. Most of the gap is how the models choose metrics compared with the NVD, and how differently the NVD scores similar bugs (Zip Slip: 4 medium, 5 high, 3 critical).
- When the level is wrong with the description, the metrics that differ are spread out: A:N->H (gpt 10), A:H->N (7 each), AV:L->N, UI:R<->N, C:H<->L, PR:L->N.

### Prompt 4, one attempt, decided before it runs

The CVSS specification's impact section reads: "Analysts should constrain impacts to a reasonable, final outcome which they are confident an attacker is able to achieve", and availability "refers to the loss of availability of the impacted system itself", while confidentiality and integrity cover "data (e.g., information, files)". Low is when "the attacker does not have control over what information is obtained, or the amount or kind of loss is limited". Prompt 3 says only "the reasonable final outcome of the attack". Prompt 4 says what the specification says, in these three points, and changes nothing else.

Rule, written now: run prompt 4 on all 110 with --samples 5, both models, replaying the check's answers. Adopt it if the two models together get at least 3 more levels right than prompt 3's final runs (72 + 69 = 141 → at least 144) and neither model loses more than 2. Otherwise keep prompt 3. No second attempt.

Then the chosen setup is run once on the fresh set, both models, --samples 5. The result for each model is its level agreement over the CVEs it scored, with the Wilson interval and the CVEs without a prediction, by CWE. F4 test 4 counts as met for a model when that agreement is at least 0.70. The two held-out results (test half and fresh set) are both reported.

### The fresh set, frozen (22:1x local time, 8 Dec)

108 CVEs: 49 CWE-22, 29 CWE-79, 19 CWE-94 and 11 CWE-78 (GitHub has no more CWE-78 CVEs that fit the rule), 345 locations, 79 repositories, no CVE of CWE-Bench-Java. Vectors: 81 from the NVD's analysts, 11 from GitHub, 11 from CISA's ADP and 5 from other CNAs; 93 in CVSS 3.1, 10 in 3.0 and 5 in 4.0. Published 2013 to 2026, 44 of them in 2024 to 2026. No model has been run on them.

    sha256 cves.csv        2d1c1f120a3797f43600cda75a46286fd8ac7ba13a612ac95bbfab679560d875
    sha256 locations.csv   10ed56b751996e4a88cf26605a759d5233702c95f393e7284cf631243a501a38
    sha256 selection.log   6fee90032b88e5f79c2c2f5cbd31767cb63e894e8f7f1e8fd84b2e30b1fece68
    sha256 build.py        c54007c9ab3243d7e9d40aade5d8ba89663c9210c8b04a3f00f3c8d5bc2f9688

Correction: the call logs of every prompt 3 run (../severity-v3/dev, dev-s5, dev-final, test) have template version f7b959203a7f, which is what load_template gives for the committed prompt. An earlier text of these notes and of docs/evaluation.md had 7c0cae874cbe, which was wrong, and both now have f7b959203a7f. The prompt didn't change between those runs.

### Prompt 4 on all 110 (../severity-v4/dev-p4)

19:02:38Z to about 19:40Z, template 6383df854e40, --samples 5, replaying the first run, dev-final and test logs, so the check's answers are the same as prompt 3's. Two checkouts timed out (CVE-2022-31159, CVE-2023-31126) and were scored in a second run with --only. US$1.49 and US$0.39.

- deepseek-flash: 73 of 110 (prompt 3: 72). CWE-22 21, CWE-78 12, CWE-79 25, CWE-94 15.
- gpt-6-luna: 70 of 110 (prompt 3: 69). CWE-22 19, CWE-78 9, CWE-79 25, CWE-94 17.
- Together 143, against 141. The rule needed 144, so prompt 4 is not adopted, and the prompt file is back to prompt 3 (f7b959203a7f). A gain of one CVE per model is within the variation between runs.

### Fresh set, the one run

Setup: prompt 3 (f7b959203a7f), --samples 5, most common level, the check parser of f06e5fe, both models, no replay, --budget 3.00 (the command's one budget, which each model gets; about US$1.5 and US$0.4 are expected, so neither should reach it). Started 19:41:28Z:

    python -m app.eval severity --model deepseek-flash --model gpt-6-luna --budget 3.00 --workers 12 --samples 5 --cves ../eval-data/severity-fresh/cves.csv --locations ../eval-data/severity-fresh/locations.csv --dir ../eval-data/severity-fresh/run

The builder was then moved into the backend as `python -m app.eval advisory-cves` (backend/app/eval/advisories.py), which reads the same answers from its cache and writes the same 108 CVEs and 345 locations to backend/app/eval/data/advisory-cves/, sorted by CVE ID, with the dataset named github-advisories. severity groups locations by CVE ID alone, so the name doesn't change what it scores.

Ended 20:18:52Z. No checkout failed, so nothing was run again. US$1.898 and US$0.454.

- deepseek-flash: 56 of 104 scored (0.538, 95% CI 0.44 to 0.63). 4 without a prediction, all "the check got no usable answer": CVE-2025-24961, CVE-2024-53677, CVE-2017-17837, CVE-2023-46650. By CWE: CWE-22 17 of 47, CWE-78 4 of 11, CWE-79 25 of 27, CWE-94 10 of 19. Metrics matched 0.82, mean score error 1.17, level steps {-2: 2, -1: 19, 0: 56, 1: 24, 2: 3}. One answer, right of predicted: 0.505, 0.550, 0.470, 0.530, 0.535, mean 0.518, sd 0.031. US$0.0176 per CVE, mean 163 s. 19 score answers and 2 check answers were cut at max_tokens.
- gpt-6-luna: 55 of 106 scored (0.519, 95% CI 0.42 to 0.61). 2 without a prediction, the check got no usable answer: CVE-2019-10436, CVE-2025-26074. By CWE: CWE-22 14 of 48, CWE-78 4 of 10, CWE-79 27 of 29, CWE-94 10 of 19. Metrics matched 0.82, mean score error 1.23, level steps {-2: 2, -1: 21, 0: 55, 1: 25, 2: 3}. One answer: 0.491, 0.509, 0.538, 0.514, 0.547, mean 0.520, sd 0.023. US$0.0042 per CVE, mean 63 s.
- Always medium: 50 of 108 (0.463).
- By who published the vector: the NVD's analysts 46 of 78 and 47 of 80 (0.59 both), the others (GitHub, CISA's ADP, CNAs) 10 of 26 (0.38) and 8 of 26 (0.31).
- NVD records of the set with the NVD's own and a second 3.x vector: 30, levels agree 22 (0.73). With CWE-Bench-Java's 36 of 52: 58 of 82 (0.71, CI 0.60 to 0.79).
- Two pairs of CVEs share an item, CVE-2024-42468 and -42469 (openHAB), CVE-2018-1270 and -1275 (Spring), and the second of each got the first's 5 answers from the run's cache. samples.py credited all 10 calls to one CVE; it now gives both the same samples, keeping each question once by its cache key, and then agrees with results.csv.
- named_cve: deepseek-flash wrote CVE-2019-0221 in a check answer ("this is the known SSI printenv XSS"), the CVE's own ID. In another check it guessed two IDs for a Jenkins plug-in advisory from memory, both wrong. gpt-6-luna named none.

By the rule above, F4 test 4 is not met for either model on the fresh set: 0.54 and 0.52, and both intervals end below 0.70. Held-out, both sets together: deepseek-flash 88 of 157 (0.56, CI 0.48 to 0.64), gpt-6-luna 87 of 159 (0.55, CI 0.47 to 0.62).

### After the fresh run: is there a way to 0.70? (9 Dec 2026, no model calls)

Both held-out sets are used now, so all 218 CVEs are development data. Leave-one-out over them (214 and 216 scored): the models' own level 0.598 and 0.574; the most common published level per CWE 0.598 and 0.602; per (CWE, model level) 0.621 and 0.519; per (CWE, model's C/I/A) 0.463 and 0.523; per (CWE, level, verdict) 0.603 and 0.542. Out of sample: the most common level per CWE in CWE-Bench-Java (CWE-22 high, CWE-78 high, CWE-79 medium, CWE-94 critical) gets 57 of the 108 fresh CVEs (0.528, CI 0.43 to 0.62), as often as the models; learned on the dev half, it gets 29 of 53 on the test half (0.547), 3 fewer than the models. So the models' level adds little to the CWE on these CVEs, no recalibration of their answers comes near 0.70, and two published scores agree 0.71. No further run was made: nothing in reach gets a new held-out set to 0.70 legitimately.

A stronger model for the score step was considered and not run. The score answers average about 490 input and 5,200 to 7,000 output tokens, so one answer costs about US$0.021 to 0.029 with deepseek-v4-pro at peak prices, US$0.024 to 0.032 with gpt-5.4-mini, US$0.05 to 0.07 with claude-sonnet-5-5 and US$0.11 to 0.14 with claude-opus-5-5, against the US$0.01 per finding that N1 leaves for the score step and grouping together. Any of them would break N1 with a single answer, so none can meet F4 test 4 within the requirements.
