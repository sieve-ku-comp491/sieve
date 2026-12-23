# Sequence diagrams

Three diagrams show the main interactions step by step: scanning a repository and importing its findings, triaging one finding, and approving and exporting a report. Each one shows its main error path.

## Scan and import

The researcher starts a scan from the scan page of the review web app or from the command line, and both send `POST /scans`. The API checks the request and records the scan as a background job. The worker then clones the repository, runs one container per analyzer, converts each analyzer's SARIF file to our finding format and stores the findings. The scan page can also choose which analyzers run. Scans take minutes, so the client reads the scan's status until it ends. When the scan ends as completed or partial, the worker queues its triage run, and the progress page shows the run's status and spend while it runs.

```mermaid
sequenceDiagram
  autonumber
  participant CL as Scan page or CLI
  participant API as REST API
  participant DB as Findings store
  participant W as Worker
  participant FS as Scanned checkout
  participant AC as Analyzer container
  participant AD as SARIF adapter

  opt the scan page
    CL->>API: GET /scope and GET /plugins
    API-->>CL: the repositories that may be scanned, and the analyzers with their languages
  end
  CL->>API: POST /scans with the repository, an optional commit and the ticked analyzers
  API->>API: check the URL and the commit, the repository against the scope, and a partial choice of analyzers against the plug-ins that are turned on
  break the request is refused
    API-->>CL: 403 or 422 with the reason, and no scan is created
  end
  API->>DB: create the scan with status queued and its scan job, in one transaction
  API-->>CL: 202 with the scan ID and the job ID
  W->>DB: take the oldest queued job and set the scan to running
  W->>FS: clone the URL of the scope entry at the asked commit
  break the scope check, the clone or the commit fails
    W->>DB: set the scan to failed, with the error
  end
  W->>DB: save the commit and the languages found in the checkout
  W->>W: choose the plug-ins for those languages, only the chosen ones if the scan names some
  break none of the chosen plug-ins reads those languages
    W->>DB: set the scan to failed, naming the plug-ins and the languages
  end
  loop for each chosen plug-in, two at a time
    W->>AC: start the container with the checkout at /src
    alt ends within its time and memory limits
      AC-->>W: SARIF file in /out
      W->>AD: convert the SARIF file
      AD-->>W: findings in our format, with a fingerprint for each
      W->>DB: store the run and its findings in one transaction
    else fails, runs past its time limit or runs out of memory
      W->>AC: stop and remove the container
      W->>DB: record the run as failed or timed_out, with the reason
    end
  end
  W->>DB: set the scan to completed, partial or failed
  opt completed or partial, with findings, and triage not turned off
    W->>DB: queue the triage run and its job, with US$0.20 per finding
  end
  loop while the scan is queued or running, or its triage run is running
    CL->>API: GET /scans/{id}
    API->>DB: read the scan, its runs, its triage run and its findings per state
    API-->>CL: the status, each analyzer's run and the triage run's spend
  end
```

Notes on the steps:

- The checks happen before anything is created or started. A repository that is not in the scope file, and that the account didn't add by its link, gets a 403, and a URL, commit or analyzer list that breaks the rules gets a 422, with no scan record (requirement F2). The worker checks the scope again and clones the URL written in the scope entry, never the one in the request.
- The scan page sends no list when every analyzer is ticked, and the CLI sends none, so the scan runs every plug-in for the checkout's languages. A list runs only those of its plug-ins that read a language of the checkout.
- The progress page reads the scan every 2 seconds while the scan or its triage run is going. The CLI reads it every 2 seconds until the scan ends, unless it was started with `--no-wait`.
- Each analyzer runs in its own container with the checkout at `/src` and writes its results to `/out`, at most two at a time. The SpotBugs plug-in first builds the project with Maven in a build container of its own, on a network that reaches only Maven Central, through `maven-proxy`.
- When an analyzer fails, runs past its time limit or runs out of memory, the worker stops its container, records the reason, and the other analyzers go on. The scan ends `partial` when at least one run succeeded and another failed, and `failed` when every run failed, so the researcher knows which findings are missing (docs/interfaces.md, Run statuses).
- Every adapter fills in a fingerprint when its tool doesn't provide one, so the same finding in a repeated scan of the same repository can be matched to the first one.
- The worker queues triage only for a scan with findings that aren't hidden, with the models of `SIEVE_TRIAGE_MODELS` or, with accounts, those of its owner's API keys, and not at all when there are none (docs/architecture.md, Background jobs).
- The checkout is kept after the scan, because the triage agent's tools and the report drafts read from it.

## Triage of one finding

Grouping runs once per scan before this, so the item can be a single finding or a duplicate group. The triage agent checks the item with the run's model, and asks the run's second model, if it has one, only when the first answer is unsure, was cut off or can't be used (docs/interfaces.md, Triage API). It then has the LLM choose the CVSS v4.0 metrics and computes the score itself. An item that no model gives a usable verdict or usable metrics for is left for the next run, with nothing saved.

```mermaid
sequenceDiagram
  autonumber
  participant TA as Triage agent
  participant DB as Findings store
  participant CC as Context collector
  participant FS as Scanned checkout
  participant LC as LLMClient
  participant API as Hosted LLM API
  participant CV as CVSS calculator

  TA->>DB: load the triage item and its findings
  TA->>CC: get the code context
  CC->>FS: read the file
  CC-->>TA: enclosing function, data-flow path, injection flag
  TA->>LC: ask triage_verdict template, code as marked data, the run's model
  LC->>LC: look up the cache
  alt cached
    LC-->>TA: cached response
  else not cached
    LC->>LC: reserve the worst-case cost in the run's budget
    break budget would be exceeded
      LC-->>TA: BudgetExceeded
      TA->>DB: mark the run stopped_at_budget and leave the item untriaged
    end
    LC->>API: request
    API-->>LC: response
    LC->>LC: charge the actual cost and log the call
    LC-->>TA: response
  end
  loop while the model asks for a tool, at most 5 times
    TA->>FS: read_file or find_definition
    FS-->>TA: code
    TA->>TA: note the comments in it that look like instructions to an AI
    TA->>LC: ask again with the tool result as marked data
    LC-->>TA: response
  end
  opt the answer is unsure, was cut off or can't be used, and the run has a second model
    TA->>LC: ask triage_verdict template, second model, with tool calls of its own
    LC-->>TA: verdict, reasoning, cited lines
  end
  break no model gave a verdict that can be used
    TA->>TA: leave the item for the next run, with nothing saved
  end
  TA->>LC: ask triage_severity template, the run's model
  LC-->>TA: CVSS v4.0 metrics, each with a justification
  TA->>CV: compute the score from the vector
  CV-->>TA: score and level, or the vector is refused
  opt the answer was cut off or can't be used, and the run has a second model
    TA->>LC: ask triage_severity template, second model
    LC-->>TA: CVSS v4.0 metrics, each with a justification
    TA->>CV: compute the score from the vector
    CV-->>TA: score and level
  end
  break no model gave metrics that can be used
    TA->>TA: leave the item for the next run, with nothing saved
  end
  TA->>DB: save the verdict, the severity and the IDs of the calls behind both, in one transaction
```

Notes on the steps:

- Every `ask` goes through the same cache and budget steps shown for the first one. If the budget runs out at any call, the run stops there. Items that were already saved keep their results, and the next run picks up the rest.
- A run triages several items at once, each in a thread of its own: 32 by default for `python -m app.triage` and the worker's triage jobs, set with `--workers` or `SIEVE_TRIAGE_WORKERS`, and one for `run_triage()` unless it is given more. After the first error or a Ctrl+C no item starts, and the run ends once the items already started have ended. It holds a lock on its scan until it ends, so a second run of the same scan can't start meanwhile (docs/interfaces.md, Triage API).
- An item left for the next run gets a new answer there only where the old one was cut off or empty. An answer that came back whole but couldn't be used comes back again from the cache, so then only another model or a changed prompt decides the item.
- The context collector extracts the enclosing function with tree-sitter, which has grammars for Python, Java and JavaScript/TypeScript, so the same steps work for all three languages. It also flags comments and strings that look like instructions to an AI, and the agent does the same for the code its tools return and for the cited lines. The flag is saved with the verdict, and the review screen shows it.
- The agent's tools read only from the scanned checkout, and the lines an adapter masks stay masked in what they return.
- The model chooses the metrics, and the calculator computes the score with FIRST's CVSS v4.0 algorithm. In evaluation runs on CVEs that only have a v3.1 vector, the agent also asks for v3.1 metrics.
- The saved call IDs link every verdict and every metric choice to its prompt and response in the LLM calls table (requirement N3).

## Approval and export

The reviewer decides on each finding on the review screen. A rejected finding never gets a report. When a finding is approved, the reviewer opens its report preview and asks for the draft. The draft calls an LLM, so the API queues it as a job and the worker's report service drafts it through `LLMClient`. Editing, approval and export run in the API. The reviewer edits the text if needed and approves it, and only then is it exported. The report service checks both approvals again at export, so nothing leaves Sieve for a finding that is not approved or for text that no person approved (requirement F5).

```mermaid
sequenceDiagram
  autonumber
  participant RS as Review screen
  participant API as REST API
  participant DB as Findings store
  participant W as Worker
  participant RP as Report service
  participant LC as LLMClient

  RS->>API: get the review queue
  API->>DB: load the findings with their verdicts and severity
  API-->>RS: findings with verdict, reasoning, cited lines and injection flag
  alt reviewer rejects the finding
    RS->>API: reject the finding
    API->>DB: save the review as rejected
    API-->>RS: done, no report is drafted
  else reviewer approves the finding
    opt reviewer edits the finding
      RS->>API: save the edited text or severity
      API->>DB: save the edit
    end
    RS->>API: approve the finding
    API->>DB: save the review as approved
    RS->>API: ask for the report
    API->>DB: queue a report_draft job
    API-->>RS: the job
    W->>DB: take the job
    W->>RP: draft the report
    RP->>DB: load the finding, its verdict, severity and locations
    RP->>LC: ask report template, code as marked data
    LC-->>RP: title, summary, impact, steps to reproduce and fix
    RP->>DB: save the report with status draft
    RS->>API: get the report until the job has ended
    API-->>RS: report preview
    opt reviewer edits the report
      RS->>API: save the edited fields
      API->>RP: save the edit
      RP->>DB: save the edit as a new version of the report
    end
    opt reviewer asks for a new draft
      RS->>API: draft the report again
      API->>DB: queue a report_draft job
      W->>DB: take the job
      W->>RP: draft the report again
      RP->>LC: ask report template, code as marked data
      LC-->>RP: title, summary, impact, steps to reproduce and fix
      RP->>DB: save the new draft as a new version of the report
      RS->>API: get the report until the job has ended
      API-->>RS: report preview
    end
    RS->>API: approve the report text
    API->>RP: approve this version
    RP->>DB: save the approval of the current version
    RS->>API: export the report in a format
    API->>RP: export the report
    RP->>DB: read the review of every finding in the report and the approval of the text
    break a finding is not approved, or the text is not approved
      RP-->>API: NotApproved
      API-->>RS: error, nothing is exported
    end
    RP->>RP: render the report with the format
    RP->>DB: save the export of this format with the text version, the path and exported_at, set the status to exported if it is the first one, and save the review of each finding
    RP-->>API: the file
    API-->>RS: the file
  end
```

Notes on the steps:

- A rejected finding is not deleted. It stays in the findings store with its review, so a repeated scan matches it by its fingerprint and doesn't show it again.
- The `ask` goes through the same cache and budget steps as in the triage diagram. If the budget has run out, no draft is created, the job fails with the reason and the approval stays saved.
- The report is drafted from the finding as the reviewer left it, including edits to its text or severity. The references include at least the finding's CWE.
- The reviewer can change any field of the report before export. An edit, or a new draft from the LLM, is saved as a new version and cancels the approval of the earlier one, so the reviewer approves the text again. The export uses the latest version, and only when that version is approved.
- The report preview reads `GET /findings/{id}/report` every 3 seconds while the draft job is queued or running, and stops when it ends. It sends the `version` on screen with each edit and approval, so a version saved meanwhile by another page gets a 409 and the preview reads the report again.
- The `NotApproved` check at export is a second guard. In normal use it passes, because the export button stays disabled until the finding and the text are approved and `refusals` is empty, but it also stops a direct call to the API for a finding or a text that was never approved.
- At export Sieve also saves which version of the text was exported and the review that approved each finding, so every exported report links to the approvals behind it (requirement F5).
- The report is exported as one file per format, Markdown in the layout from docs/interfaces.md, or the HackerOne or Bugcrowd layout of the same section. Each format is exported once, passes the same checks, and the report can go out in all three. The first export locks the text and the findings.
