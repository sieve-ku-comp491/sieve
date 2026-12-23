# Use cases

This is what Sieve does for its user, before the screens and the API are built. The diagram source is [use-cases.puml](use-cases.puml) and the exported picture is [use-cases.svg](use-cases.svg). To change the diagram, edit the .puml file and export it again with `plantuml -tsvg docs/use-cases.puml`.

![Use case diagram](use-cases.svg)

## Actors

Everyone who uses Sieve is a researcher: someone who reviews public source code, for example on an open-source bug bounty program. Several can share one Sieve, each with an account of their own (docs/database.md, Accounts). The hosted LLM APIs (DeepSeek, Claude, GPT and others) are an outside service that Sieve calls during triage and report writing, and they only receive public code. The HackerOne API is an outside service used only by the stretch goals. The mock platform server is a test server that stands in for a bug bounty platform, so nothing is ever submitted to a real program.

## Use cases

1. Say what may be scanned. The researcher lists repositories in the scope file, or adds a public one by its link on GitHub. A scan of any other repository is refused.
2. Start a scan and follow it. The researcher starts a scan of a listed repository from the scan page of the web app or from the command line, optionally at a commit, and can tick which analyzers run. Sieve runs the analyzers and stores their findings, then triages them (use case 3). The progress page shows each step, each analyzer's run and the triage's spend until the review screen opens.
3. Triage findings with AI. After every scan that ends as completed or partial, Sieve groups duplicate findings, asks the LLM for a verdict on each finding, and scores its severity. The researcher does not start this step, it is part of every scan, unless it is turned off in the settings.
4. View findings and duplicate groups. The researcher sees the findings of a scan on the review screen, with duplicates shown together as one group.
5. Read the AI verdict and reasoning. From the list the researcher opens a finding and sees the verdict (true positive, false positive or unsure), the reasoning, the cited code lines and the CVSS severity.
6. Approve, reject or edit a finding. The researcher decides on each finding, with the keyboard or the buttons, and can correct its text or severity before approving it.
7. Generate and export a report. For an approved finding the researcher asks for a draft from the report preview, and Sieve drafts a report with a summary, impact, steps to reproduce, a fix and references. The researcher edits the text, or asks for a new draft, approves it, and only then exports it as Markdown. The preview lists what is missing before export. Rejected and unreviewed findings are never exported.
8. Set the LLM provider and budget. The researcher chooses which hosted models Sieve uses for the triage that follows a scan with the `SIEVE_TRIAGE_MODELS` setting, or for one run with `python -m app.triage`, which also takes the run's budget. On a Sieve with accounts, each person connects their own API keys, and the models follow from those. A run queued after a scan gets US$0.20 for each finding. A run stops when the next call would go over its budget.

## Stretch use cases

These are only started after the minimum viable product works (week 7).

9. Import the scope from HackerOne. Sieve reads a program's in-scope assets through the HackerOne API, and refuses to report on assets outside that scope. It extends use case 1.
10. Run a PoC check. Sieve writes steps to reproduce a finding and runs them against a local Docker copy of the application, then marks the finding as verified. It extends use case 7.
11. Export in platform formats. The report is filled into the HackerOne and Bugcrowd report forms. It extends use case 7.
12. Submit to the mock server. The formatted report is sent to a mock platform server, so submission can be tested without contacting a real program. It extends use case 11.
