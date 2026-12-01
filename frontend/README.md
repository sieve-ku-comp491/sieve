# Front end

The review web app (T5.1): React, built with Vite and served by nginx in the `web` service of `docker-compose.yml`, as in docs/architecture.md. nginx forwards every request under `/api/` to the back end, without the `/api` prefix, so the app calls `/api/health` and the back end serves `/health`.

## With Docker Compose

From the repository root:

    docker compose up --build

The app is at http://localhost:8080. The header shows "API up" when the back end answers. To see findings before scans run end to end, load a saved Semgrep run as "Load a saved Semgrep run of PyGoat" in the main README describes.

A scan started from the CLI goes on to triage when it ends, and the review queue follows both: the bar at the top shows the scan's latest triage run with its models, its cost against its budget and per finding (requirement N1), and the error of a run that failed. While the scan or the run is still going, the queue reads the scan and its findings again every 5 seconds, so the counts, the cost and the verdicts appear as triage saves them.

## Screens

The screens follow the mockups in docs/ui-mockups.md:

- Review queue (`#/`, or `#/scans/<scan ID>` for another scan): the scan with its plug-in runs and triage run, the findings per state, the filters for status, tool, severity and verdict, a search on file or rule, and one row per triage item. Members of a duplicate group on the same page are shown under one row, and the row takes the group's size and its members' states from the queue row itself (`group_size` and `group_states`), so a group split across pages still reads "group of 2, 1 shown here" and stays undecided, with "1 of 2 approved", until every member has a decision. The filters are kept in the address, so a filtered queue can be bookmarked.
- Finding detail (`#/findings/<finding ID>`): the code around the finding with the analyzer's lines in red, the lines the AI cited in yellow and lines that look like instructions to an AI in orange, the analyzer's message, the AI's verdict and reasoning, the CVSS v4.0 score with the reason for each metric, the group's members and the history. Before triage, the verdict and the severity show a placeholder.
- Approve, Reject and Edit save through the API (docs/finding-states.md, "Saving decisions and edits through the API"). They stay disabled until the finding has a verdict, and after it is reported. Type your name next to "researcher" in the header first: it is saved with each decision and edit, and kept in this browser.
- Report preview (`#/findings/<finding ID>/report`, the Report button of the finding detail): Export is not offered for a finding that isn't approved, and a group's report waits until every member has a decision, leaving its rejected members out. For an approved finding, Draft the report queues a draft that the worker writes, and the page updates when it's done. The report shows every part of the Markdown file, with a tab for the file itself, Edit text, Draft again and Approve text make or approve a version, and the versions list who drafted, edited and approved each one. Export writes the file to `./exports` once the export check, which shows the API's own `refusals`, has nothing missing.

## For development

You need Node.js 22. In this folder:

    npm ci
    npm run dev

The app is at http://localhost:5173 and reloads when you save a file. The development server forwards `/api` to the back end at http://localhost:8000, so start the back end too, with Docker Compose or with uvicorn. Set `API_URL` to use another address.

## Lint

    npm run lint

CI runs the same command on every pull request.
