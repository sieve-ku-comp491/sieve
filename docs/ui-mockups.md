# UI mockups

The screens of the review web app as the MVP builds them: the scan page and a scan's progress page, the review queue, the finding detail and the report preview, and the analyzers page of #166. Requirement N7, test 1 checks the finding detail against the design review's mockups in docs/ui/ (D1.1), not against these screenshots, which show what was built.

Figma file: https://www.figma.com/design/dgtGG5MUcoDXTBwoS258YN/Sieve-UI-mockups?node-id=0-1

The images are screenshots of the app in frontend/ at 1440 by 900, taken against a mock API, except the scan page and the analyzers page, which show a running Sieve. The review screens show PyGoat's findings at commit `2aa4cc1` as #120 built them. The scan page and the progress page show a scan of the same commit with Bandit, Gitleaks and Semgrep, whose plug-in runs give the 130, 10 and 153 results of docs/evaluation.md, Triage of a PyGoat scan. The triage run's progress, cost and state counts on the progress page are illustrative. frontend/README.md describes each screen and its keys in full.

The statuses on every screen are the states of docs/finding-states.md, and the fields come from the endpoints in docs/interfaces.md.

The mockups of the design review (D1.1), which T5.1 built the first version of the app from, are in docs/ui/ with the HTML they were made from in docs/ui/html/. Their layout changed in #120, and the scan and progress pages were added in #124 and #126, but the fields and the rules below are the same.

## Scan page

![Scan page](../frontend/screenshots/scan-page.png)

New scan in the header opens it (`#/scan`).

- A field for the link of any public repository on GitHub, and with a link the reason that the person may scan it. A link to a branch, tag or commit scans that one. Its repository then stays in the list with the reason, where it can be removed.
- The repositories from `GET /scope`, the person's own and those of the scope file, each with the reason it may be scanned (requirement F2). Sieve scans no other repository.
- A checkbox for each analyzer from `GET /plugins` that is turned on, with its version and the languages it reads, all ticked at first. The worker runs the ticked analyzers that read the repository's languages. Add or remove opens the analyzers page.
- A field for a branch, tag or commit. Empty scans the default branch.
- Start scan calls `POST /scans` and opens the scan's progress page. It stays disabled until there is a link with a reason or a picked repository, and an analyzer is ticked.
- The latest scans are listed under the analyzers, each a link to its progress page.

## Analyzers

![Analyzers](../frontend/screenshots/plugins.png)

Analyzers in the header opens it (`#/plugins`), as does Add or remove on the scan page. The screenshot shows njsscan, added from a zip file, next to the analyzers that come with Sieve.

- Every plug-in from `GET /plugins`, with its version, its languages and where an uploaded one comes from. Its tick turns it off and on, and no scan runs one that is off.
- Remove, only for an uploaded one, asks first. Earlier scans keep its findings.
- Add an analyzer takes the page of its folder at a commit on GitHub or GitLab, or a zip file. A line under the forms says that its Dockerfile runs on this machine with internet access.
- The latest uploads from `GET /plugins/uploads`, read again every 2 seconds while one is waiting or being built. One that wasn't added says why, with the end of the build's output when its image couldn't be built.

## Account

![Account](../frontend/screenshots/account.png)

On a Sieve with accounts, the header shows the person's email address in place of the field for a name, and it opens this page (`#/account`).

- The LLM providers from `GET /account`, each with the model that triages with its key and whether our evaluation measured it. Connect takes a key, and from then on only its last four characters are shown. Replace and Remove do what they say.
- Which models triage the person's scans now, what triage sends to the provider, and what a run may cost.
- Sign out, which ends the login of the browser.

The progress page of a scan without triage offers to connect a key, or with a key to triage it now.

## Scan progress

![Scan progress](../frontend/screenshots/scan-progress.png)

- One row per step, like the export check of the report preview: the queue, the checkout, the analyzers, triage and the review. Each says done, running, waiting or failed.
- The analyzers row has a table with each plug-in run's status, files, results and time, and the reason of a run that failed or timed out.
- The triage row shows the share of findings triaged and the run's spend against its budget of US$0.20 per finding (requirement N1). A run stopped at its budget or failed says so here, with its error.
- The page reads the scan again every 2 seconds until the triage run ends.
- Open the review queue is offered as soon as the scan has findings, so the review can start while triage is still going.
- The panel on the right gives the repository, the ref asked for, the commit, the languages, the analyzers, the models and the budget.

## Review queue

![Review queue](../frontend/screenshots/queue.png)

- One row per triage item: a finding, or a duplicate group shown as one row that opens to list its members (use case 4). Each row shows the severity, verdict, tool, rule, file, CWE and status.

![Review queue with a group opened](../frontend/screenshots/queue-group.png)

- A group's row says how many members are decided ("3 of 5 decided"), and stays undecided until every member has a decision. A member row shows the analyzer's own severity when triage gave the group one score.
- Severity is the CVSS v4.0 score from triage, sorted from critical down, with the level as four bars.
- The rail on the left has the scan picker, the status of the latest triage run and the error of a run that failed or stopped at its budget, and Scan details with the plug-in runs and the triage run's models, cost and budget (requirement N1).
- The findings in each state, as filters. Under them, the findings hidden because an earlier review applies to them (docs/finding-states.md, "When a repeated scan finds it again"). Tool, severity and verdict filters open below, and the search takes a path or a rule. The filters are kept in the address.
- A pink mark after the file means a comment or string in the code reads like an instruction to an AI.
- While the scan or its triage run is going, the queue reads the scan and its findings again every 5 seconds.

## Finding detail

Everything a reviewer needs to decide is on one screen (requirement N7):

![Finding detail](../frontend/screenshots/finding-detail.png)

- The code around the finding. The analyzer's lines are on a band with a bar in the accent color, the lines the AI cited have a seam at their left edge, and lines that read like an instruction to an AI are on a band of their own, with a banner above the code that links to them (`injection_lines`). When they are only in another file that the model read, the banner names that file, and its link opens the lines under the code. When more than one file has such lines, the banner says so, and the lines outside the code shown are listed under it. Marks lists what each mark means. Show 20 lines above and below widen the window.
- The AI's verdict (true positive, false positive or unsure), the CVSS v4.0 score and level, the reasoning, and the cited lines as links.
- Score details: the CVSS v4.0 vector with the one-line reason for each of the 11 base metrics. The score is computed from the vector, not chosen by the AI.
- The analyzer's message, the group's members with the reason the group was formed, other findings on the same lines and the history of the finding's states are sections that open and close.
- Approve, Reject and Edit at the bottom, each with its key. They stay disabled until the finding has a verdict, and after it is reported. Previous and Next go through the queue page.
- Before triage, one tile reading "Not triaged yet" stands in for the verdict, the score and the reasoning.

### Edit

![Finding detail while editing](../frontend/screenshots/finding-edit.png)

Edit lets the reviewer change the verdict, the reasoning and the CVSS vector before deciding, with a note. The score is computed again from the new vector. The AI's values are shown next to the fields, because they stay as they are: the edit is saved next to them (`finding_edits`). After saving, the finding is `edited` until the reviewer approves or rejects it.

## Report preview

![Report preview](../frontend/screenshots/report-preview.png)

The Report button of the finding detail opens it (`#/findings/<finding ID>/report`).

- Before the finding is approved, there is no report, and Export says why it is disabled. For an approved finding, Draft the report queues a draft that the worker writes, and the page updates when it's done.
- The report on a sheet, in the fields of the report schema in docs/interfaces.md as the Markdown export lays them out: title, severity with score and vector, locations, summary, impact, steps to reproduce, fix and references. The Markdown file tab shows the file itself.
- Edit text and Draft again make a new version, and the AI's draft stays as an earlier one. A new version undoes the approval of the text. Text versions lists who drafted, edited and approved each one.
- The export check beside the sheet lists what is missing, with the API's own `refusals`, and Approve text approves the version on the sheet. Export is disabled until the finding and the current text are both approved (requirement F5). The report service checks the same things again when it exports.
- A group's report waits until every member has a decision, and covers the approved members. A rejected member is left out, and the export check says so.

## Updating the Figma file

The file has one page with a frame for each screen. The design review's frames stay on it, as docs/ui/ keeps them here.

1. Open the Figma file above and add a section named "MVP" under the design review's frames.
2. Drag the eight PNGs from frontend/screenshots/ into it, in the order of this document: the scan page, the analyzers, the scan progress, the review queue, the queue with a group opened, the finding detail, the edit form and the report preview.
3. Check that the link above still opens the file for anyone with the link.

## Reviewers

- Riad: how the verdict, the reasoning and the cited code are shown on the finding detail.
- Daniyal: the report preview, and the scan and progress pages.
