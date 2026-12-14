# Sequence diagrams

Three diagrams show the main interactions step by step: scanning a repository and importing its findings, triaging one finding, and approving and exporting a report. Each one shows its main error path.

## Scan and import

The researcher starts a scan from the command line or the review screen. The scan service checks the repository against the scope file, runs one container per analyzer, converts each analyzer's SARIF file to our finding format and stores the findings. Scans take minutes, so the API starts the scan as a background job and returns right away, and the client reads the scan's status until it is finished. Triage starts after this, once per scan: when the scan ends as completed or partial, the worker queues its triage run, and the review screen shows the run's status and cost while it runs.

```mermaid
sequenceDiagram
  autonumber
  participant CL as CLI or review screen
  participant API as REST API
  participant SS as Scan service
  participant DB as Findings store
  participant FS as Scanned checkout
  participant AC as Analyzer container
  participant AD as SARIF adapter

  CL->>API: start a scan of a repository
  API->>SS: check the repository against the scope file
  break repository is not in the scope file
    SS-->>API: refused
    API-->>CL: error, no scan is created
  end
  API->>DB: create the scan with status running
  API-->>CL: scan ID, the scan continues as a background job
  SS->>FS: check out the repository at the scanned commit
  loop for each analyzer, one container each
    SS->>AC: start the container with the checkout at /src
    alt finishes within the time limit
      AC-->>SS: SARIF file in /out
      SS->>AD: convert the SARIF file
      AD-->>SS: findings in our format, with a fingerprint for each
      SS->>DB: store the findings
    else runs past the time limit
      SS->>AC: stop and remove the container
      SS->>DB: record that this analyzer timed out
    end
  end
  SS->>DB: set the scan status to finished, with any failed analyzers listed
  Note over SS,DB: the worker queues the scan's triage run and its job, US$0.02 per finding
  CL->>API: get the scan status
  API->>DB: read the scan
  API-->>CL: finished, number of findings, failed analyzers
```

Notes on the steps:

- The scope check happens before anything is created or started. A repository that is not in the scope file gets an error and no scan record (requirement F2).
- The client repeats the status request while the status is `running`. Only the last request is shown.
- Each analyzer runs in its own container with the checkout at `/src` and writes its results to `/out`. The Java plug-in builds the project with Maven inside its container before it runs SpotBugs.
- When an analyzer runs past its time limit, the scan service stops its container and goes on with the next analyzer. The scan still finishes, with that analyzer listed as failed, so the researcher knows its findings are missing. An analyzer that exits with an error or writes no valid SARIF file is handled the same way.
- Every adapter fills in a fingerprint when its tool doesn't provide one, so the same finding in a repeated scan of the same repository can be matched to the first one.
- The checkout is kept after the scan, because the triage agent's tools read from it.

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
- The context collector extracts the enclosing function with tree-sitter, which has grammars for Python, Java and JavaScript/TypeScript, so the same steps work for all three languages. It also flags comments and strings that look like instructions to an AI. The flag is saved with the verdict, and the review screen shows it.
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
