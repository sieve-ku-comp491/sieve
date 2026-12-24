# Front end

The review web app (T5.1): React, built with Vite and served by nginx in the `web` service of `docker-compose.yml`, as in docs/architecture.md. nginx forwards every request under `/api/` to the back end, without the `/api` prefix, so the app calls `/api/health` and the back end serves `/health`.

## With Docker Compose

From the repository root:

    docker compose up --build

The app is at http://localhost:8080. The header shows a plain square while the back end answers, and "API down" when it does not. To see findings before scans run end to end, load a saved Semgrep run as "Load a saved Semgrep run of PyGoat" in the main README describes.

A scan started from the CLI goes on to triage when it ends, and the review queue follows both: the rail on the left shows the error of a triage run that failed, and its Scan details section shows the scan's latest triage run with its models, its cost against its budget and per finding (requirement N1). While the scan or the run is still going, the queue reads the scan and its findings again every 5 seconds, so the counts, the cost and the verdicts appear as triage saves them.

## Landing page

`landing.html` is a page of its own beside the app: what Sieve does, the results and the team. The shared Sieve on AWS shows it to people who aren't signed in (docs/architecture.md, On AWS). On a laptop it is at http://localhost:8080/landing.html. Its styles and scripts are in the page itself, and only its fonts come from `src/landing.css`.

## Screens

The screens started from the mockups in docs/ui-mockups.md. The PNGs in screenshots/ show them now, at 1440 by 900, most of them against a mock API with PyGoat's findings: the queue, a group opened in it, the finding detail, its edit form, a group's report preview, the scan page, the analyzers page and a scan's progress page.

- Review queue (`#/`, or `#/scans/<scan ID>` for another scan): the scan with its plug-in runs and triage run, the findings per state, the filters for status, tool, severity and verdict, a search on file or rule, and one row per triage item. Members of a duplicate group on the same page are shown under one row, and the row takes the group's size and its members' states from the queue row itself (`group_size` and `group_states`), so a group split across pages still reads "group of 2, 1 shown here" and stays undecided, with "1 of 2 approved", until every member has a decision. The filters are kept in the address, so a filtered queue can be bookmarked. Download, at the bottom, saves every finding that matches the filters in one Markdown file (docs/interfaces.md, Review screen API).
- Finding detail (`#/findings/<finding ID>`): the code around the finding with the analyzer's lines on a band with a bar in the accent color, the lines the AI cited marked by a seam at their left edge and lines that look like instructions to an AI on a band of their own (the Marks button names each mark), then the AI's verdict, the CVSS v4.0 score and the reasoning. The analyzer's message, the reason for each metric, the group's members, other findings on the same lines and the history are sections that open and close. Before triage, one tile reading "Not triaged yet" stands in for the verdict, the score and the reasoning.
- Approve, Reject and Edit save through the API (docs/finding-states.md, "Saving decisions and edits through the API"). They stay disabled until the finding has a verdict, and after it is reported. Type your name in the "Researcher" field of the header first: it is saved with each decision and edit, and kept in this browser. With accounts, your email address takes its place.
- Report preview (`#/findings/<finding ID>/report`, the Report button of the finding detail): the report on a sheet, with the export check beside it. Export is not offered for a finding that isn't approved: it stays disabled with the reason above the Export button, and a group's report waits until every member has a decision, leaving its rejected members out. For an approved finding, Draft the report queues a draft that the worker writes, and the page updates when it's done. The sheet shows every part of the Markdown file, with a tab for the file itself. Edit text and Draft again make a new version, Approve text in the export check approves the version on the sheet, and Text versions lists who drafted, edited and approved each one. Export writes the file in the chosen format (Markdown, HackerOne or Bugcrowd) to `./exports` once the export check, which lists the API's own `refusals`, has nothing missing. A report is exported once per format, and the banner has a download of each file.
- Proof of concept (docs/poc.md): the report preview has a Proof of concept panel under the export check. Write PoC guide asks the worker for a guide from the model and Draft again for a new version of it. Until a version is approved, the PoC guide section stays open under the panel and Approve guide sits next to the text that counts as verified, so the guide is read before it is approved. Run the check runs its PoC in the sandbox against a local copy of the target. The panel shows whether the PoC was verified, the guide's steps and requests, and the log of the latest check, and it reads the PoC again every 3 seconds while a job runs. The finding detail of an approved finding says "PoC verified", "PoC not verified", "PoC could not run" or "PoC not checked", and a queue row shows a PoC mark once its report's PoC has a check.
- Scan page (`#/scan`, New scan in the header): a field for the link of a repository on GitHub and for the reason it may be scanned, the repositories from `GET /scope`, each with the reason it may be scanned, a checkbox for each analyzer from `GET /plugins` that is turned on, with the languages it reads, all ticked at first, a field for a branch, tag or commit (the default branch when it's empty), and Start scan, which calls `POST /scans` with the ticked analyzers and opens the scan's progress page. The worker runs the ticked analyzers that read the repository's languages. The latest scans are listed under the repositories, each a link to its progress page.
- Analyzers (`#/plugins`, in the header): every plug-in, turned off and on with its tick, and a form that adds one from its folder on GitHub or GitLab, at a commit, or from a zip file. The worker checks an upload and builds its image, and the list of the latest uploads says how far each one is, or why it wasn't added. An uploaded plug-in can be removed, and earlier scans keep its findings. docs/interfaces.md, Adding and removing a plug-in, has the rules.
- Account (`#/account`, the email address in the header, on a Sieve with accounts): the person's own API keys, which triage their scans, and Sign out. docs/llm-provider.md, Keys of an account, says what happens to a key.
- Scan progress (`#/scans/<scan ID>/progress`): the steps of the scan as rows like the report preview's export check: the queue, the checkout, the analyzers with each run's status, files, results and time, the triage run with the share of findings triaged and its spend against its budget, and the review. It reads the scan again every 2 seconds until the triage run ends, and offers the review queue as soon as the scan has findings.

## Keys

Every key has a button that does the same, and no key runs while you type in a field. The Keys button on the queue and on the finding detail lists the keys of that screen.

- Review queue: `j` and `k` move the cursor, `Enter` opens the finding, `x` opens or closes a group, `/` goes to the search field, `?` shows or hides the key list.
- Finding detail: `a` approves, `r` rejects, `e` edits, `[` and `]` go to the previous and next finding of the queue page, `w` wraps the code, `m` shows or hides the legend of the code marks, `d` opens or closes every section of the page, `?` shows or hides the key list, `Escape` closes the key list or a form. `[` and `]` wait while a form is open.

Sections that are closed stay closed across findings: which ones are open is kept in this browser.

## For development

You need Node.js 22. In this folder:

    npm ci
    npm run dev

The app is at http://localhost:5173 and reloads when you save a file. The development server forwards `/api` to the back end at http://localhost:8000, so start the back end too, with Docker Compose or with uvicorn. Set `API_URL` to use another address.

## Lint

    npm run lint

CI runs the same command on every pull request.
