# Data flow

This document shows how a finding moves from an analyzer's SARIF output to an exported report, and exactly which data leaves the researcher's machine. It is the basis for requirement N4: only public code goes to outside APIs, code is passed to the LLM as marked data, and API keys stay out of the repository.

## Diagram

Rectangles are processes, cylinders are data stores, and rounded boxes are people and outside services. The dashed box is the boundary of the researcher's machine: every arrow that crosses it to an outside service is listed in the next section. The researcher sits at the machine, so the arrows to and from the researcher are not network traffic. Dashed arrows are stretch goals.

The flow is split in two. The scope, the checkout and the findings store appear in more than one place. The first half starts where the researcher starts a scan, on the web app's scan page or with the CLI, and the second half starts when the worker queues the scan's triage run. The run groups the scan, checks each item and scores it, all within one budget.

### From the repository to findings

```mermaid
flowchart TB
  researcher([Researcher])

  subgraph machine [Researcher's machine]
    scope[(Scope)]
    manifests[(Plug-in manifests)]
    scanpage[Scan page and progress page]
    check[REST API: scope and plug-in check]
    clone[Clone and export the commit]
    checkout[(Checkout in sieve-data)]
    build[Java build step]
    proxy[maven-proxy]
    analyzer[Analyzer container, no network]
    sarif[(SARIF file)]
    adapter[Adapter]
    store[(Findings store)]
    platform[Platform module]
  end

  git([Git hosting])
  maven([Maven Central])
  h1([HackerOne API])

  scope -->|"GET /scope: allowed repositories and reasons"| scanpage
  manifests -->|"GET /plugins: analyzers and their languages"| scanpage
  researcher -->|repository, commit and analyzers| scanpage
  scanpage -->|"POST /scans: repository URL, commit, analyzers"| check
  researcher -->|"repository URL and commit, through the CLI"| check
  scope -->|allowed repositories| check
  manifests -->|plug-in names| check
  check -->|"scan and its job, only after both checks pass"| store
  store -->|scan job| clone
  scope -->|URL of the scope entry| clone
  clone -->|"repository URL and commit"| git
  git -->|public source code| clone
  clone -->|files only, no links or .git| checkout
  manifests -->|images of the chosen plug-ins that read the checkout's languages| analyzer
  checkout -->|source, read-only| build
  build -->|dependency requests| proxy
  proxy -->|HTTPS, CONNECT to repo.maven.apache.org:443 only| maven
  maven -->|dependencies| proxy
  build -->|compiled classes and libraries| analyzer
  checkout -->|source, read-only| analyzer
  analyzer -->|SARIF 2.1.0| sarif
  sarif --> adapter
  checkout -->|flagged lines| adapter
  adapter -->|findings| store
  store -->|"GET /scans/{id}: status, plug-in runs, triage run"| scanpage
  platform -.->|token and program handle| h1
  h1 -.->|program scope| platform
  platform -.->|in-scope assets| scope

  classDef stretch stroke-dasharray: 5 5
  class h1,platform stretch
  style machine stroke-dasharray: 8 4
```

### From findings to reports

```mermaid
flowchart TB
  researcher([Researcher])

  subgraph machine [Researcher's machine]
    checkout[(Checkout in sieve-data)]
    store[(Findings store)]
    subgraph triage ["Triage run, one job per scan"]
      dedup[Grouping]
      fp[False-positive check]
      sev[Severity scoring]
    end
    provider[Provider interface]
    calls[(LLM calls table and cache)]
    review[Review screen]
    report[Report service]
    exports[(./exports folder)]
  end

  llm([Hosted LLM APIs])

  store -->|findings of a completed or partial scan| dedup
  checkout -->|enclosing functions, found with tree-sitter| dedup
  dedup -->|duplicate groups and the calls behind them| store
  store -->|triage items, without hidden findings| fp
  checkout -->|enclosing function, code read by tools| fp
  fp -->|verdict| sev
  checkout -->|cited lines, read by tools| sev
  sev -->|verdict with CVSS vector and score, and the calls behind both| store
  dedup -->|pairs text similarity leaves unclear| provider
  fp -->|finding details and code as marked data| provider
  sev -->|finding details and code as marked data| provider
  report -->|approved finding and code as marked data| provider
  provider -->|prompts| llm
  llm -->|responses| provider
  provider -->|prompts, responses, model versions, costs| calls
  store -->|findings, verdicts, scores| review
  checkout -->|cited code| review
  researcher -->|approve, reject or edit| review
  review -->|review decisions| store
  store -->|approved findings only, in a report_draft job| report
  checkout -->|lines around the findings and cited lines, masked| report
  report -->|report drafts| store
  researcher -->|approve report text| review
  report -->|Markdown, after both approvals| exports
  exports -->|submits by hand| researcher

  style machine stroke-dasharray: 8 4
```

## Data that crosses the machine boundary

During a scan and its triage:

| Data | Direction | Between | When | What it contains | Limits |
|---|---|---|---|---|---|
| Clone request | out | worker to Git hosting | once per scan | the repository URL and commit | only repositories in the scope file or added by their link on GitHub, cloned from the URL listed there, without credentials, redirects or submodules, so only public repositories work (F2) |
| Source code | in | Git hosting to worker | once per scan | the repository at that commit | exported without symbolic links, the .git folder or the tools' ignore files (docs/interfaces.md) |
| Plug-in request | out | worker to GitHub or GitLab | once per plug-in added by URL | the repository URL and commit of the plug-in | only github.com and gitlab.com, without credentials or redirects, so only public repositories work (docs/interfaces.md) |
| Requests from the Java build | out | Java build container to Maven Central, through `maven-proxy` | Java builds only | whatever the build sends. Maven sends the names and versions of the dependencies, but the build also runs code from the scanned project, such as Maven plug-ins named in its pom.xml, and that code can send any data it chooses, including the public source it was given. | only through a tunnel to `repo.maven.apache.org`: the build container is on an internal network, and the proxy allows no other host name. That host is on Cloudflare, so the tunnel can also reach other sites on Cloudflare (docs/interfaces.md). |
| Dependencies | in | Maven Central to Java build container | Java builds only | JAR files | kept in the repository's own Maven cache volume |
| Prompts for deduplication | out | provider interface to the LLM API | only for pairs of findings or groups whose text similarity is from 0.3 to 0.6, at most 50 a scan, and the same again with the run's second model when the first is unsure or its answer can't be used | for each finding in the pair: tool, rule, CWEs, message, file path, line numbers and the flagged code | code only in the marked data block |
| Prompts for the false-positive check | out | provider interface to the LLM API | once per triage item and once more per tool call, and the same again with the run's second model, if it has one, when the first is unsure | the finding details above, the enclosing function, the data-flow path when there is one, and the code the agent reads with its tools, at most 5 tool calls per item | code only in the marked data block |
| Prompts for severity scoring | out | provider interface to the LLM API | once per triage item whose verdict came from a model, and again with the run's second model when the first gives no usable answer | the finding details, the verdict and reasoning, and the cited code | code only in the marked data block |
| Prompts for report drafts | out | provider interface to the LLM API | once per approved finding or group, and again for each new draft, in a `report_draft` job of the worker, charged to the scan's latest triage run | the rules, CWEs and locations of the approved findings, the verdict's reasoning and cited lines, the severity with its justifications, the code around them, and for a new draft the text before it, the reviewer's edits included | only after the finding is approved |
| Prompts for PoC guides (stretch) | out | provider interface to the LLM API | when the researcher asks for a guide, and once more when the answer is not a guide | the report's title, summary and steps, the finding's rules, CWEs, verdict and masked code, and the name and sandbox address of the local copy of the target (docs/poc.md) | only for a report of an approved finding. The PoC itself runs only in the sandbox, against a local copy, and sends nothing outside. |
| LLM responses | in | LLM API to provider interface | for every prompt | the model's text and token counts | stored in the LLM calls table with the prompt (N3) |
| LLM API key | out | provider interface to the LLM API | with every request | the key, in the request's authentication header over HTTPS | only to the provider the key belongs to, never in the request's content |
| HackerOne request (stretch) | out | platform module to the HackerOne API | when the researcher imports a program's scope | the researcher's HackerOne API name and token, in the authentication header, and the program's handle | stretch goal S3 |
| Program scope (stretch) | in | HackerOne API to the platform module | the same | the program's assets and whether each is in scope | stretch goal S3 |

The LLM providers can keep prompts and responses for a while under their API terms, for example for abuse monitoring. That is one more reason Sieve sends only public code.

When Sieve is installed or updated, or a plug-in is added, never during a scan:

| Data | Direction | Between | What it contains |
|---|---|---|---|
| Image and package downloads | out and in | Docker and the image builds to Docker Hub, GitHub, PyPI, npm and Maven Central | requests for the pinned base images, the semgrep-rules repository, and the Python, JavaScript and Java packages the images install. No code or findings from a scan. The image of an uploaded plug-in downloads whatever its Dockerfile names, from any host. |

When the evaluation harness runs (`python -m app.eval`, docs/evaluation.md), from a developer's checkout and never during a scan:

| Data | Direction | Between | What it contains |
|---|---|---|---|
| Dataset downloads | out and in | `python -m app.eval fetch` to GitHub | a `git fetch` of each dataset and target application in `backend/app/eval/sources.toml` at its pinned commit. No code or findings from a scan. |
| CVE lookups | out and in | `python -m app.eval cves` to the NVD API, services.nvd.nist.gov | one request for each CWE-Bench-Java CVE with a known vulnerable location, with the CVE ID, and the researcher's NVD key in the `apiKey` header when `NVD_API_KEY` is set. The answer is the CVE's published CVSS data. |
| Pilot prompts | out and in | provider interface to the LLM API | `python -m app.eval pilot`: one prompt per sampled Benchmark finding, with its details and the case file of the neutral copy as marked data |

Prompts carry no repository name or URL and no CVE IDs or CVE descriptions, so the model judges the code and not what it may remember about the project. File paths, package names and the code itself can still identify a well-known project such as WebGoat, which is why the evaluation also renames benchmark files and test names before triage, as planned in the proposal's risk analysis.

## What stays on the machine

- The findings store: findings, duplicate groups, verdicts, reviews, reports and the LLM call log. The database is only on the Compose project's internal network and has no published port.
- The scope file, the links that people add, and review decisions.
- Exported reports. They are written to the `./exports` folder, from which the web app offers them for download, and the researcher submits them by hand. Sieve has no code that submits to a real bug bounty platform. The stretch submission client (S4) is built and tested only against the mock server, which runs on the machine.
- API keys and tokens, as content. The LLM API keys and the HackerOne token are read from environment variables that come from an `.env` file that Git ignores, and only the worker container gets them. They leave the machine only as the authentication header of requests to their own service, as the table above shows. With accounts, people connect their own LLM API keys in the web app instead. Those are in the database, encrypted so that only the worker can open them (docs/llm-provider.md, Keys of an account). No key is ever written into a prompt, a log or a report, and Gitleaks checks every pull request for keys committed by mistake (N4).

## Guarantees and where they are enforced

| Guarantee | Enforced by | Tested in |
|---|---|---|
| Only public code reaches the LLM APIs | the scope check before cloning, cloning the listed URL without credentials, and refusing commits that aren't on a branch or tag of the listed repository (F2) | T2.4 |
| API keys never reach a prompt | the keys exist only in the worker, in its environment or opened for one job. The export drops symbolic links, so no file in the checkout can point to the worker's environment, and every read of the checkout goes through one reader that refuses paths that leave it (docs/class-diagrams.md). | T2.1, with a planted link to `/proc/self/environ` |
| Code is passed as data, never as instructions | the prompt templates, which put code only inside the marked data block (docs/class-diagrams.md) | T3.1 |
| Every request to an LLM goes through one place | the provider interface is the only code that holds the API keys and calls the APIs | T3.1 |
| Analyzers can't send anything out | `--network none` on every analyzer container. Only the Java build step has network, and it reaches only the tunnel to Maven Central's host name (docs/interfaces.md). | T2.1 |
| Scanned code can't hide its own findings | the plug-ins turn off in-source suppression, the export drops the tools' ignore files, and the adapters keep suppressed results (docs/interfaces.md). The exception is SpotBugs, which drops results marked `@SuppressFBWarnings` before it writes SARIF, while Semgrep's Java rules still see that code. | T2.2 |
| Nothing is exported before approval | the report service checks the finding's latest review and the approval of the report's current text before it writes a file (F5). The API requires a token, and no container that Sieve starts can reach it. | T5.2 |
| API keys never reach the repository | `.env` is in `.gitignore`, and Gitleaks scans the full history in CI | T1.3 |

## Secrets in the scanned code

The scanned repositories are public, so any secret their authors committed is already public. Sieve doesn't promise to keep such secrets away from the LLM, and it can't: other tools flag the same lines, such as Semgrep's rules for hard-coded keys, and the triage agent reads the code around a finding.

What Sieve does is narrower:

- Gitleaks runs with `--redact`, so its SARIF file doesn't contain the secret values.
- The Gitleaks adapter replaces every line that Gitleaks flagged with `REDACTED` before it stores the snippet or computes the fingerprint (docs/finding-format.md). The Gitleaks finding itself never stores the secret.
- The review screen shows the code as it is, without hiding anything.
