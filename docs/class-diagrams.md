# Class diagrams

Four interfaces let us add an analyzer, a model provider or a report format without changing the core (requirement N5). Each diagram shows the interface and at least one implementation. The triage stage has no interface of that kind, but its diagrams show how one triage run groups a scan, checks each item and scores it.

The names are those of the code in `backend/app` on main after #126. The diagrams leave out private helpers, except a few of the runner's that the text below refers to.

## Plug-in and SARIF adapter

Two interfaces keep the analyzers out of the core. A plug-in is a Docker image described by its manifest (`PluginManifest`), and `PluginRunner` runs any plug-in the same way, through the plug-in contract in docs/interfaces.md. A `SarifAdapter` turns one tool's SARIF file into findings in the format of docs/finding-format.md. Adding an analyzer means adding a plug-in directory and one adapter class. The Semgrep plug-in and its adapter are the examples.

### Plug-in

```mermaid
classDiagram
  direction LR
  class ScanService {
    +start_scan(repo_url: str, commit: str, plugins: list~str~) StartedScan
    +run_scan(scan_id: str) str
  }
  class StartedScan {
    +scan_id: str
    +job_id: str
    +repo_url: str
  }
  class ScanQueue {
    <<interface>>
    +create_scan(repo_url: str, commit_sha: str, requested_ref: str, plugins: list~str~) tuple
  }
  class PostgresJobQueue {
    +create_scan(repo_url: str, commit_sha: str, requested_ref: str, plugins: list~str~) tuple
    +claim(kinds: list~str~) Job
    +finish(job_id: str, error: str)
    +recover_interrupted() list~str~
  }
  class ScanStore {
    <<interface>>
    +get_scan(scan_id: str) ScanRequest
    +update_scan(scan_id: str, status: str, error: str, languages: list~str~, commit_sha: str)
    +create_run(scan_id: str, plugin: PluginManifest) PluginRun
    +update(run: PluginRun)
    +save_findings(run: PluginRun, result: AdapterResult) list~str~
  }
  class PostgresRunStore {
    +create_scan(repo_url: str, commit_sha: str, requested_ref: str) str
    +get_scan(scan_id: str) ScanRequest
    +update_scan(scan_id: str, status: str, error: str, languages: list~str~, commit_sha: str)
    +create_run(scan_id: str, plugin: PluginManifest) PluginRun
    +update(run: PluginRun)
    +save_findings(run: PluginRun, result: AdapterResult) list~str~
  }
  class ScanRequest {
    +scan_id: str
    +repo_url: str
    +commit_sha: str
    +requested_ref: str
    +status: str
    +plugins: tuple~str~
  }
  class ScopeFile {
    +path: Path
    +entries: list~ScopeEntry~
    +load(path: Path)$ ScopeFile
    +allows(repo_url: str) ScopeEntry
  }
  class ScopeEntry {
    +url: str
    +reason: str
    +normalized_url: str
  }
  class CheckoutExporter {
    +export(entry: ScopeEntry, ref: str, dest: Path) str
  }
  class CheckoutReader {
    +root: Path
    +resolve(relative: str) Path
    +is_file(relative: str) bool
    +read_lines(relative: str) list~str~
  }
  class PluginRegistry {
    +load(plugins_dir: Path)$ PluginRegistry
    +get(name: str) PluginManifest
    +all() list~PluginManifest~
    +for_languages(languages: set~str~) list~PluginManifest~
  }
  class PluginManifest {
    +name: str
    +image: str
    +languages: tuple~str~
    +adapter: str
    +tool_version: str
    +rules_version: str
    +timeout_seconds: int
    +build: BuildStep
    +load(path: Path)$ PluginManifest
    +from_dict(data: dict)$ PluginManifest
    +scans_every_file() bool
  }
  class BuildStep {
    +image: str
  }
  class ScanTarget {
    +scan_id: str
    +repo_url: str
  }
  class PluginRunner {
    +engine: ContainerEngine
    +store: RunStore
    +settings: RunnerSettings
    +run(scan: ScanTarget, plugin: PluginManifest, run: PluginRun) PluginRun
    +remove_leftovers(scan_id: str)
    -_prepare_dirs(run: PluginRun, plugin: PluginManifest) tuple
    -_build_spec(scan: ScanTarget, plugin: PluginManifest, run: PluginRun) ContainerSpec
    -_scan_spec(scan: ScanTarget, plugin: PluginManifest, run: PluginRun, with_build: bool) ContainerSpec
    -_check_output(checkout: Path, out_dir: Path, plugin: PluginManifest, run: PluginRun) PluginRun
  }
  class RunnerSettings {
    +data_dir: Path
    +data_volume: str
    +build_network: str
    +memory: str
    +cpus: float
    +scan_pids_limit: int
    +build_pids_limit: int
    +from_env(environ: dict)$ RunnerSettings
  }
  class RunStore {
    <<interface>>
    +create_run(scan_id: str, plugin: PluginManifest) PluginRun
    +update(run: PluginRun)
  }
  class RunLog {
    +path(run_id: str) Path
    +append(run_id: str, text: str)
  }
  class ContainerEngine {
    <<interface>>
    +run(spec: ContainerSpec, timeout_seconds: float) ContainerResult
    +image_digest(image: str) str
    +remove_labeled(label: str, value: str)
    +network_is_internal(name: str) bool
  }
  class DockerEngine {
    +from_env()$ DockerEngine
    +run(spec: ContainerSpec, timeout_seconds: float) ContainerResult
    +image_digest(image: str) str
    +remove_labeled(label: str, value: str)
    +network_is_internal(name: str) bool
  }
  class ContainerSpec {
    +image: str
    +mounts: list~Mount~
    +network: str
    +env: dict
    +labels: dict
    +user: str
    +read_only: bool
    +tmpfs: list~str~
    +cap_drop: list~str~
    +no_new_privileges: bool
    +memory: str
    +cpus: float
    +pids_limit: int
    +sysctls: dict
  }
  class Mount {
    +target: str
    +read_only: bool
    +volume: str
    +subpath: str
    +host_path: str
  }
  class ContainerResult {
    +exit_code: int
    +timed_out: bool
    +out_of_memory: bool
    +start_failed: bool
    +log: str
  }
  class SarifValidator {
    +validate(path: Path) dict
  }
  class InvalidSarif {
    <<exception>>
    +reason: str
  }
  class PluginRun {
    +run_id: str
    +scan_id: str
    +plugin: str
    +image: str
    +image_digest: str
    +tool_version: str
    +rules_version: str
    +status: RunStatus
    +reason: Reason
    +exit_code: int
    +started_at: datetime
    +finished_at: datetime
    +files_scanned: int
    +result_count: int
    +dropped_count: int
    +sarif_path: str
    +log_path: str
  }
  class RunStatus {
    <<enumeration>>
    pending
    building
    running
    succeeded
    skipped
    failed
    timed_out
  }
  class Reason {
    <<enumeration>>
    exit_code
    missing_sarif
    nothing_scanned
    invalid_sarif
    out_of_memory
    build_failed
    runner_error
    interrupted
  }

  ScanService ..> StartedScan : returns
  ScanService --> ScanQueue
  ScanService --> ScanStore
  ScanService --> ScopeFile
  ScanService --> CheckoutExporter
  ScanService --> PluginRegistry
  ScanService --> PluginRunner
  ScanService --> AdapterRegistry
  ScanService --> SarifValidator
  ScanService --> RunLog
  ScanService ..> CheckoutReader
  ScanQueue <|.. PostgresJobQueue
  ScanStore <|.. PostgresRunStore
  RunStore <|.. PostgresRunStore
  ScanStore ..> ScanRequest
  ScopeFile o-- ScopeEntry
  CheckoutExporter ..> ScopeEntry
  PluginRegistry o-- PluginManifest
  PluginManifest *-- BuildStep
  PluginRunner --> ContainerEngine
  PluginRunner --> SarifValidator
  PluginRunner --> RunStore
  PluginRunner --> RunLog
  PluginRunner --> RunnerSettings
  PluginRunner ..> ScanTarget
  ContainerEngine <|.. DockerEngine
  ContainerEngine ..> ContainerSpec
  ContainerEngine ..> ContainerResult
  ContainerSpec *-- Mount
  RunStore ..> PluginRun : stores
  PluginRun --> RunStatus
  PluginRun --> Reason
  SarifValidator ..> InvalidSarif : raises
  note for PluginManifest "Example: the Semgrep plug-in<br>name = semgrep, adapter = semgrep<br>image = sieve-plugin-semgrep:1.183.0-16b9e6d<br>languages = python, java, javascript, typescript<br>timeout_seconds = 600, no build step"
```

How `ScanService` works:

1. `start_scan()` runs in the API, where the service has a `ScanQueue` and the plug-ins but no `ScanStore` or runner. It gets the plug-ins as a function, `PluginCatalog.enabled()` in `backend/app/plugins/catalog.py`, which puts those in `plugins/` and the uploaded ones into a new `PluginRegistry` on every call, without those turned off. It checks the repository with `ScopeFile.allows()`, which returns the matching scope entry, and otherwise looks for it among those that the account added by their link (`RepositoryStore.urls()`). It refuses any other repository before anything else (requirement F2), and `split_ref()` turns the commit into a full hash or a branch, tag or short hash. When the request names plug-ins, each has to be in the `PluginRegistry`, or `PluginChoiceError` refuses it. Only then does `ScanQueue.create_scan()` store the scan, with its chosen plug-ins, and its `scan` job in one transaction. It returns a `StartedScan`, and the worker calls `run_scan()` when it takes the job.
2. `run_scan()` checks the scope and loads the plug-ins again, so a repository taken out of the scope after the scan was queued is not cloned, and a scan whose chosen plug-in was removed or turned off meanwhile fails and names it. It then calls `CheckoutExporter.export()`. The exporter clones the URL from the scope entry without credentials, redirects or submodules, refuses a commit that isn't on a branch or tag of that repository or whose files take more than 1 GB, and exports the files into `sieve-data` without the .git folder, symbolic links or the tools' ignore files. It returns the full commit hash, which the scan stores. `run_scan()` then finds the languages in the checkout with `detect_languages()` and asks `PluginRegistry.for_languages()` for the plug-ins to run. A scan that chose its plug-ins keeps only those of them, and fails with an error naming them when none reads a language of the checkout.
3. For each plug-in, `ScanStore.create_run()` stores a `PluginRun` as `pending`, so the run's ID exists before any container starts: the containers' labels and folders use it. A plug-in whose adapter isn't in the `AdapterRegistry` fails as `runner_error` before its container starts. The others run at most two at a time, each through `PluginRunner.run()` with a `ScanTarget` of the scan's ID and repository URL. The runner creates the run's folders with `_prepare_dirs()` and gives them to user 10001, and updates the status through `RunStore.update()` at every change: `building`, `running`, and the end status.
4. The runner builds a `ContainerSpec` with every flag from docs/interfaces.md as a field, with `_build_spec()` for the build container and then `_scan_spec()` for the scan container, within one time limit. Because the flags are fields, the runner's tests can check them with a fake engine. Before a build step, `ContainerEngine.network_is_internal()` has to confirm that the build network is internal and has no address of the host. `ContainerEngine.run()` waits until the container exits or the limit passes, and removes the container in every case, including when it was created but failed to start. `RunLog` keeps both steps' output in the run's log, up to 5 MB.
5. The runner turns the result into a status and a `Reason`. It uses the exit code, `timed_out`, `out_of_memory` and `start_failed` from `ContainerResult`, and then, in `_check_output()`, `SarifValidator.validate()`, whose `InvalidSarif` carries the reason `missing_sarif` or `invalid_sarif`, and the functions `read_scan_info()` and `count_files()` for `nothing_scanned`. It records the image digest and the versions in the `PluginRun`.
6. As each succeeded run ends, `ScanService` validates its SARIF file, passes it to the plug-in's adapter (below), and `ScanStore.save_findings()` stores all of the run's findings and the run with its dropped count in one transaction, which also matches the findings to earlier scans of the repository. The adapter's warnings go to `RunLog`. A run whose findings can't be stored fails as `runner_error`, and a failed run doesn't stop the others.
7. When every run has ended, `scan_status()` gives the scan `completed`, `partial` or `failed` by the rules in docs/interfaces.md, and `run_scan()` returns it. The worker then queues the scan's triage run (Triage stage, below).

`PostgresJobQueue` and `PostgresRunStore` implement the queue and the stores on the `jobs`, `scans`, `analyzer_runs`, `findings` and `locations` tables of docs/database.md. `PostgresRunStore.create_scan()` is used only by `python -m app.store load-sarif`, which stores a saved run without a job.

`ContainerEngine` is an interface so that the runner's tests can use a fake engine without Docker, and so that Podman could be added later. `DockerEngine` uses the Docker SDK for Python, version 7.2.0 or later. `remove_leftovers()` removes containers labeled with a scan's ID, for scans that were running when the worker stopped.

`CheckoutReader` is the one way to read a checkout. It resolves every path and refuses any that leaves the checkout. The adapters use it, and so do the triage stage's `ContextCollector` and `AgentTools` and the report store, so that no read can follow a path out of the checkout.

### SARIF adapter

```mermaid
classDiagram
  direction LR
  class SarifAdapter {
    <<interface>>
    +tool: str
    +to_findings(sarif: dict, run: PluginRun, reader: CheckoutReader) AdapterResult
  }
  class BaseSarifAdapter {
    <<abstract>>
    +to_findings(sarif: dict, run: PluginRun, reader: CheckoutReader) AdapterResult
    #find_rule(run: dict, result: dict) dict
    #normalize_path(uri: str, base_id: str, base_ids: dict) str
    #cwes(rule: dict, result: dict) list~str~
    #tool_severity(rule: dict, result: dict) str
    #tool_score(rule: dict) float
    #confidence(rule: dict, result: dict) str
    #tool_fingerprint(result: dict) str
    #region(physical: dict) dict
    #snippet(region: dict) str
    #keep(result: dict) bool
    #mask(lines: list~str~, location: Location) list~str~
  }
  class SemgrepAdapter {
    +tool: str
    #confidence(rule: dict, result: dict) str
    #tool_fingerprint(result: dict) str
  }
  class BanditAdapter {
    +tool: str
    #confidence(rule: dict, result: dict) str
    #region(physical: dict) dict
    #snippet(region: dict) str
  }
  class SpotBugsAdapter {
    +tool: str
    +to_findings(sarif: dict, run: PluginRun, reader: CheckoutReader) AdapterResult
    #normalize_path(uri: str, base_id: str, base_ids: dict) str
  }
  class EslintAdapter {
    +tool: str
    #cwes(rule: dict, result: dict) list~str~
  }
  class GitleaksAdapter {
    +tool: str
    #cwes(rule: dict, result: dict) list~str~
    #mask(lines: list~str~, location: Location) list~str~
  }
  class AdapterRegistry {
    +get(name: str) SarifAdapter
  }
  class AdapterResult {
    +findings: list~Finding~
    +dropped: dict
    +warnings: list~str~
    +more_warnings: int
    +dropped_count: int
  }
  class Fingerprinter {
    +assign(findings: list~Finding~, file_lines: dict)
  }
  class Finding {
    +finding_id: str
    +scan_id: str
    +run_id: str
    +tool: str
    +tool_version: str
    +rule_id: str
    +rule_description: str
    +rule_help_uri: str
    +cwe: list~str~
    +message: str
    +tool_severity: str
    +tool_score: float
    +tool_confidence: str
    +location: Location
    +related_locations: list~Location~
    +data_flow: list~FlowStep~
    +fingerprint: str
    +fingerprint_ambiguous: bool
    +context_hash: str
    +suppressed: bool
    +tool_fingerprint: str
    +language: str
    +raw: dict
  }
  class Location {
    +file: str
    +start_line: int
    +end_line: int
    +start_column: int
    +end_column: int
    +snippet: str
  }
  class FlowStep {
    +step: int
    +message: str
  }

  SarifAdapter <|.. BaseSarifAdapter
  BaseSarifAdapter <|-- SemgrepAdapter
  BaseSarifAdapter <|-- BanditAdapter
  BaseSarifAdapter <|-- SpotBugsAdapter
  BaseSarifAdapter <|-- EslintAdapter
  BaseSarifAdapter <|-- GitleaksAdapter
  AdapterRegistry o-- SarifAdapter
  BaseSarifAdapter --> Fingerprinter
  SarifAdapter ..> AdapterResult : returns
  AdapterResult *-- Finding
  Finding *-- Location
  Finding *-- FlowStep
  Location <|-- FlowStep
```

`BaseSarifAdapter` does the mapping that is the same for every tool, as described in docs/finding-format.md: it finds each result's rule, keeps only results that `keep()` accepts, normalizes paths, reads CWEs from tags, relationships and taxa, applies the default level, marks suppressed results, maps locations and code flows, and takes `tool_version` from the plug-in run. It reads each flagged file once through `CheckoutReader`, applies `mask()`, and passes the masked lines of all files to `Fingerprinter.assign()`. The fingerprinter computes the fingerprints and the context hashes with the functions `fingerprint()` and `context_hash()` of `app.adapters.fingerprint`, and the `fingerprint_ambiguous` flags for all findings of the run at once, since the occurrence numbers depend on the other findings. Because it only gets lines that `mask()` has already handled, no secret that an adapter masks can reach a hash.

`to_findings()` returns an `AdapterResult` with the findings, the number of results dropped for each reason, and the warnings for the run's log. It fills `finding_id` only when the findings store saves the finding.

A tool's adapter overrides only what its tool does differently:

- `SemgrepAdapter.confidence()` reads the `HIGH CONFIDENCE`, `MEDIUM CONFIDENCE` and `LOW CONFIDENCE` rule tags, and `tool_fingerprint()` returns nothing, because Semgrep without a login writes `requires login` instead of a fingerprint.
- `BanditAdapter.confidence()` reads each result's `issue_confidence` property. `region()` moves the location to the line Bandit reports when the SARIF region starts above it, and `snippet()` returns nothing, so the snippet is read from the checkout, because Bandit's own snippet can come from the wrong line (docs/finding-format.md).
- `SpotBugsAdapter.normalize_path()` also tries the source folders the Java build step listed, because SpotBugs writes paths relative to a source folder when it doesn't know the folder. Its `to_findings()` keeps the run's `CheckoutReader` for that while it maps the run.
- `EslintAdapter.cwes()` maps the rules of eslint-plugin-security to CWEs with the table in docs/finding-format.md, because the plug-in gives none.
- `GitleaksAdapter.cwes()` returns `CWE-798`, and `mask()` replaces every flagged line with `REDACTED`. In other adapters `mask()` returns the lines unchanged.

Each adapter is tested against a saved SARIF file from a real run of its tool (requirement F1).

## LLM provider

Every LLM call goes through `LLMClient`. It renders the prompt template, answers a repeated request from the cache, checks the run's budget, calls the provider, prices the answer and logs the call. A provider only knows how to send one request to one API, so adding a provider means writing one class and adding its models to `backend/app/llm/models.json`. docs/llm-provider.md has the details.

### Client

```mermaid
classDiagram
  direction LR
  class LLMClient {
    +providers: dict
    +job_id: str
    +triage_run_id: str
    +build_request(template: PromptTemplate, values: dict, code: list~CodeBlock~, model: str, max_tokens: int, effort: str, history: list~Message~) LLMRequest
    +ask(template: PromptTemplate, values: dict, code: list~CodeBlock~, model: str, max_tokens: int, effort: str, history: list~Message~) LLMResponse
  }
  class PromptTemplate {
    +name: str
    +version: str
    +text: str
    +system_message() Message
    +render(values: dict, code: list~CodeBlock~) tuple~Message~
  }
  class CodeBlock {
    +path: str
    +start_line: int
    +end_line: int
    +text: str
  }
  class Message {
    +role: str
    +content: str
  }
  class Catalog {
    +checked_on: str
    +providers: dict
    +default_model: str
    +get(model: str) ModelInfo
    +worst_case_cost(info: ModelInfo, request: LLMRequest) Decimal
    +cost(provider: str, attempts: list~Attempt~, during: tuple) Decimal
    +ceiling_price(provider: str) Price
  }
  class ModelInfo {
    +name: str
    +provider: str
    +price: Price
    +long_context_price: Price
    +long_context_above: int
    +off_peak: OffPeak
    +temperature: bool
    +server_fallbacks: bool
    +cost(usage: Usage, during: tuple) Decimal
  }
  class Price {
    +input: Decimal
    +output: Decimal
    +cache_read: Decimal
    +cache_write: Decimal
    +cost(usage: Usage) Decimal
  }
  class OffPeak {
    +price_factor: Decimal
    +peak_hours: list
    +peak_days: set
    +is_peak(moment: datetime) bool
  }
  class Budget {
    +limit_usd: Decimal
    +spent_usd: Decimal
    +remaining_usd: Decimal
    +reserve(amount_usd: Decimal) Reservation
  }
  class Reservation {
    +amount_usd: Decimal
    +charge(cost_usd: Decimal)
    +release()
  }
  class BudgetExceeded {
    <<exception>>
  }
  class ResponseCache {
    <<interface>>
    +get(key: str) LLMResponse
    +put(key: str, response: LLMResponse)
  }
  class CallLog {
    <<interface>>
    +record(record: CallRecord)
  }
  class PostgresCallStore {
    +create_table()
    +record(record: CallRecord)
    +get(key: str) LLMResponse
    +put(key: str, response: LLMResponse)
  }
  class CallRecord {
    +id: str
    +job_id: str
    +triage_run_id: str
    +provider: str
    +model: str
    +model_version: str
    +template_name: str
    +template_version: str
    +messages: list~Message~
    +response_text: str
    +stop_reason: str
    +attempts: list~Attempt~
    +cost_usd: Decimal
    +duration_ms: int
    +cached: bool
    +cache_key: str
    +request_id: str
    +error: str
    +created_at: datetime
  }
  class LLMProvider {
    <<abstract>>
    +complete(request: LLMRequest) LLMResponse
  }

  LLMClient --> Catalog
  LLMClient --> Budget
  LLMClient --> ResponseCache
  LLMClient --> CallLog
  LLMClient --> LLMProvider
  LLMClient ..> PromptTemplate
  PromptTemplate ..> CodeBlock
  PromptTemplate ..> Message
  Catalog o-- ModelInfo
  ModelInfo *-- Price
  ModelInfo *-- OffPeak
  Budget ..> Reservation : returns
  Budget ..> BudgetExceeded : raises
  ResponseCache <|.. PostgresCallStore
  CallLog <|.. PostgresCallStore
  CallLog ..> CallRecord : stores
```

How `ask()` works:

1. `build_request()` takes the model from the `Catalog`, or its `default_model` when the call names none. `PromptTemplate.render()` gives a system message with the template text and the rules for data, and a user message made by `data_block()`: one JSON object with the values and each `CodeBlock`'s path, lines and text, between markers whose id is a hash of the content. Code never goes into the instructions (requirement N4). Earlier turns in `history` have to be the model's answers or blocks made by `data_block()`.
2. The cache key is a hash of the model, the messages, `max_tokens`, the effort, the temperature and the fallback setting. On a hit, `ask()` returns the cached response with `cached` set, and logs it at no cost.
3. Before the call, `Budget.reserve()` sets aside `Catalog.worst_case_cost()`: every byte of the prompt counted as a token at the model's highest input price, and `max_tokens` at its output price, with a second attempt added when Claude's refusal fallbacks are on. If that doesn't fit in what is left, it raises `BudgetExceeded` and nothing is sent (requirement N1).
4. The provider sends the request. `Catalog.cost()` prices each `Attempt` at its own model's price, with the long-context or off-peak price where models.json has one, and `Reservation.charge()` replaces the reservation with that cost. A failed call releases its reservation.
5. `CallLog.record()` stores a `CallRecord` with the prompt, the response, the exact model version, the attempts with their tokens, the cost and the duration in the llm_calls table. Its id comes back as `call_id`, which verdicts link to (requirement N3). If the write fails, the record goes to the error log, and the answer is still returned.

`PostgresCallStore` is both the call log and the cache: `get()` returns the latest complete answer with the same key from llm_calls. The tests use `InMemoryCallLog` and `InMemoryResponseCache` instead.

### Providers

```mermaid
classDiagram
  direction LR
  class LLMProvider {
    <<abstract>>
    +name: str
    +api_key_variable: str
    +refused_variables: list~str~
    +complete(request: LLMRequest)* LLMResponse
  }
  class AnthropicProvider {
    +base_url: str
    +complete(request: LLMRequest) LLMResponse
  }
  class OpenAIProvider {
    +base_url: str
    +complete(request: LLMRequest) LLMResponse
  }
  class ChatCompletionsProvider {
    +label: str
    +base_url: str
    +base_url_variable: str
    +base_url_host: str
    +max_tokens_field: str
    +resolved_base_url()$ str
    +body_fields(request: LLMRequest) dict
    +effort_fields(effort: str) dict
    +sampling_fields(temperature: float) dict
    +complete(request: LLMRequest) LLMResponse
  }
  class DeepSeekProvider
  class QwenProvider {
    +body_fields(request: LLMRequest) dict
    +effort_fields(effort: str) dict
  }
  class GLMProvider {
    +effort_fields(effort: str) dict
    +sampling_fields(temperature: float) dict
  }
  class KimiProvider {
    +effort_fields(effort: str) dict
  }
  class BedrockProvider
  class LLMRequest {
    +model: str
    +messages: list~Message~
    +max_tokens: int
    +effort: str
    +temperature: float
    +server_fallbacks: bool
  }
  class LLMResponse {
    +text: str
    +model_version: str
    +stop_reason: StopReason
    +raw_stop_reason: str
    +attempts: list~Attempt~
    +usage: Usage
    +request_id: str
    +cost_usd: Decimal
    +duration_ms: int
    +cached: bool
    +call_id: str
  }
  class Attempt {
    +model: str
    +usage: Usage
  }
  class Usage {
    +input_tokens: int
    +output_tokens: int
    +cache_read_tokens: int
    +cache_write_tokens: int
  }
  class StopReason {
    <<enumeration>>
    complete
    max_tokens
    refusal
    other
  }
  class ProviderError {
    <<exception>>
    +retryable: bool
  }
  class MissingAPIKey {
    <<exception>>
    +variable: str
  }

  LLMProvider <|-- AnthropicProvider
  LLMProvider <|-- OpenAIProvider
  LLMProvider <|-- ChatCompletionsProvider
  ChatCompletionsProvider <|-- DeepSeekProvider
  ChatCompletionsProvider <|-- QwenProvider
  ChatCompletionsProvider <|-- GLMProvider
  ChatCompletionsProvider <|-- KimiProvider
  ChatCompletionsProvider <|-- BedrockProvider
  LLMProvider ..> LLMRequest
  LLMProvider ..> LLMResponse : returns
  LLMProvider ..> ProviderError : raises
  ProviderError <|-- MissingAPIKey
  LLMResponse *-- Attempt
  LLMResponse --> StopReason
  Attempt *-- Usage
```

`providers_from_env()` imports each class listed under `providers` in models.json and sets it up when its key variable is set. A provider reads its key only from the environment, passes its API's base URL to the SDK, and refuses to start while one of its `refused_variables` is set, because the SDK would add that to every request. It turns the SDK's errors into `ProviderError`, whose `retryable` says whether trying again later can help.

DeepSeek, Qwen, GLM, Kimi and Amazon Bedrock serve OpenAI's Chat Completions format, so they extend `ChatCompletionsProvider` and override only how their API takes the output limit, the effort and the temperature. `QwenProvider.body_fields()` splits `max_tokens` between thinking and answer, because Qwen's own `max_tokens` leaves out the thinking. `GLMProvider.sampling_fields()` sends `do_sample: false` instead of a temperature of 0, and `KimiProvider` and `BedrockProvider` send `max_completion_tokens`. Each `Attempt` in a response is one model run with its own tokens: a Claude refusal fallback adds a second one, charged at its own model's price.

Temperature 0 goes only to models that accept it, as marked in models.json. `LLMClient` doesn't choose between models: a call that names none goes to `default_model`, deepseek-flash, and the triage agent asks the run's model about every item and its second model, if it has one, only when the first is unsure.

## Triage stage

Grouping, the false-positive check and the score step run as one stage: a triage run of one scan, with one budget and one `LLMClient` (#94). The run itself is a set of functions in `backend/app/triage/run.py`, shown below as the module `triage_run`, and the steps are classes. docs/interfaces.md, Triage API, has the inputs and outputs of each step.

### Triage run and grouping

```mermaid
classDiagram
  direction LR
  class triage_run {
    <<module>>
    +triage_scan(conninfo: str, scan_id: str, budget_usd: Decimal, models: list~str~, data_dir: Path, workers: int, cvss_v31: bool) TriageResult
    +queue_triage(conninfo: str, scan_id: str, budget_usd: Decimal, models: list~str~) tuple
    +run_triage(conninfo: str, run: TriageRun, data_dir: Path, job_id: str, workers: int, cvss_v31: bool) TriageResult
    +start_run(conninfo: str, scan_id: str, budget_usd: Decimal, models: list~str~) TriageRun
    +load_run(conninfo: str, run_id: str) TriageRun
    +scan_budget(conninfo: str, scan_id: str) Decimal
    +save_verdict(conninfo: str, run_id: str, item: TriageItem, verdict: Verdict, severity: Severity) str
  }
  class TriageRun {
    +id: str
    +scan_id: str
    +model: str
    +second_model: str
    +budget_usd: Decimal
    +status: str
    +cost_usd: Decimal
    +error: str
  }
  class TriageResult {
    +run: TriageRun
    +items: list~TriageItem~
    +verdicts: dict
    +severities: dict
    +decided_before: set~str~
    +groups: list~Group~
  }
  class ScanBusy {
    <<exception>>
  }
  class dedup_store {
    <<module>>
    +group_scan(conninfo: str, scan_id: str, lookup: FunctionLookup, later_steps: list~GroupingStep~, triage_run_id: str) list~Group~
    +scan_findings(conn: Connection, scan_id: str) list~ScanFinding~
    +save_groups(conn: Connection, scan_id: str, groups: list~Group~)
  }
  class GroupingStep {
    <<interface>>
    +group(findings: list~ScanFinding~, groups: list~Group~) list~Group~
  }
  class RuleStep {
    +group(findings: list~ScanFinding~, groups: list~Group~) list~Group~
  }
  class SimilarityStep {
    +group(findings: list~ScanFinding~, groups: list~Group~) list~Group~
  }
  class LLMStep {
    +questions: int
    +stopped: str
    +group(findings: list~ScanFinding~, groups: list~Group~) list~Group~
  }
  class TextScorer {
    +similarity(a: ScanFinding, b: ScanFinding) float
  }
  class ScanFinding {
    +finding_id: str
    +tool: str
    +rule_id: str
    +cwe: tuple~str~
    +message: str
    +tool_severity: str
    +file: str
    +start_line: int
    +end_line: int
    +rule_description: str
    +snippet: str
    +language: str
  }
  class Group {
    +members: list~ScanFinding~
    +method: str
    +reason: str
    +rule: str
    +similarity: float
    +llm_call_ids: list~str~
    +group_id: str
    +representative: ScanFinding
    +check()
  }
  class FunctionLookup {
    <<interface>>
    +enclosing_function(file: str, line: int) FunctionSpan
  }
  class TreeSitterFunctionLookup {
    +enclosing_function(file: str, line: int) FunctionSpan
    +functions(file: str) list~FunctionSpan~
  }
  class NoFunctionLookup {
    +enclosing_function(file: str, line: int) FunctionSpan
  }
  class FunctionSpan {
    +name: str
    +start_line: int
    +end_line: int
  }

  triage_run ..> TriageRun : records
  triage_run ..> TriageResult : returns
  triage_run ..> ScanBusy : raises
  triage_run ..> dedup_store : groups the scan
  triage_run ..> LLMClient : one per run
  triage_run ..> Budget : one per run
  dedup_store ..> GroupingStep : runs in order
  GroupingStep <|.. RuleStep
  GroupingStep <|.. SimilarityStep
  GroupingStep <|.. LLMStep
  SimilarityStep --> TextScorer
  LLMStep --> TextScorer
  LLMStep --> LLMClient
  RuleStep --> FunctionLookup
  SimilarityStep --> FunctionLookup
  LLMStep --> FunctionLookup
  FunctionLookup <|.. TreeSitterFunctionLookup
  FunctionLookup <|.. NoFunctionLookup
  FunctionLookup ..> FunctionSpan
  GroupingStep ..> Group
  Group o-- ScanFinding
  TriageResult *-- TriageRun
```

How a triage run works:

1. When a scan job ends with the scan `completed` or `partial`, the worker calls `queue_scan_triage()` in `backend/app/worker.py`. It sets the budget with `scan_budget()`, US$0.20 for each finding that isn't hidden, and `queue_triage()` records a `TriageRun` as `running` together with its `triage` job, in one transaction. The worker runs that job with `load_run()` and `run_triage()`. From the command line, `python -m app.triage` calls `triage_scan()`, which takes the scan's lock, records the run with `start_run()` and calls `run_triage()` the same way.
2. `run_triage()` takes a PostgreSQL advisory lock on the scan, or raises `ScanBusy` when another run holds it, and makes one `LLMClient` with a `Budget` of the run's `budget_usd` and the run's ID, so every call of the run is charged to it (Client, above). It reads the scan's checkout through one `CheckoutReader` and parses it with one `TreeSitterFunctionLookup`.
3. Unless the scan has groups or a run that grouped it, `group_scan()` groups it once: `RuleStep` with the lookup, then `SimilarityStep` and `LLMStep`, which asks the run's model, and its second model when the first is unsure, about the pairs that `TextScorer` leaves unclear. The groups and the links to their calls are saved, and `grouped_at` is set on the run, in one transaction.
4. `scan_items()` in `backend/app/context/store.py` reads the scan's items through `ContextCollector` (below). The items an earlier run of the scan decided are skipped. For each of the rest, `FalsePositiveCheck.check()` gives a `Verdict`, `SeverityScore.score()` gives a `Severity` when the verdict came from a model, and `save_verdict()` saves both with the links to their calls in `verdict_llm_calls`, in one transaction. With `workers` above 1, that many items run at a time, each in a thread of its own.
5. The run ends as `finished`, as `stopped_at_budget` when `Budget` raises `BudgetExceeded`, or as `failed` with the error. Its `cost_usd` is the sum of its calls in `llm_calls`, written after each item and at the end. `TriageResult` gives the caller the items, the verdicts and severities by item ID, the items decided before and the groups the run made.

### Check and score

```mermaid
classDiagram
  direction LR
  class ContextCollector {
    +item(item_id: str, findings: list~Finding~, repo: Repo, others: list~Flagged~) TriageItem
    +context(findings: list~Finding~, others: list~Flagged~) CodeContext
  }
  class InjectionScanner {
    +lines(file: str, start_line: int, end_line: int) list~tuple~
  }
  class TriageItem {
    +item_id: str
    +findings: list~Finding~
    +context: CodeContext
    +repo: Repo
  }
  class CodeContext {
    +code: str
    +location: Lines
    +function: FunctionSpan
    +data_flow: list~FlowStep~
    +injection_lines: list~Lines~
    +injection_suspected: bool
  }
  class Repo {
    +scan_id: str
    +commit: str
  }
  class Lines {
    +file: str
    +start_line: int
    +end_line: int
  }
  class FalsePositiveCheck {
    +check(item: TriageItem) Verdict
  }
  class SeverityScore {
    +score(item: TriageItem, verdict: Verdict) Severity
  }
  class AgentTools {
    +call(request: dict, near: str) ToolResult
    +read_file(path: str, start_line: int, end_line: int) ToolResult
    +find_definition(symbol: str, near: str) ToolResult
    +injections(places: list~Lines~) list~Lines~
    +lines(relative: str) list~str~
    +line_count(relative: str) int
    +canonical(path: str) str
  }
  class ToolResult {
    +values: dict
    +code: list~CodeBlock~
    +injection_lines: list~Lines~
  }
  class Verdict {
    +verdict: str
    +reasoning: str
    +cited_lines: list~Lines~
    +injection_suspected: bool
    +injection_lines: list~Lines~
    +model: str
    +llm_calls: list~str~
    +answered: bool
  }
  class Severity {
    +cvss_v4: Cvss
    +cvss_v31: Cvss
    +model: str
    +llm_calls: list~str~
  }
  class Cvss {
    +vector: str
    +score: float
    +level: str
    +justifications: dict
  }

  ContextCollector --> CheckoutReader
  ContextCollector --> FunctionLookup
  ContextCollector --> InjectionScanner
  ContextCollector ..> TriageItem : builds
  TriageItem *-- CodeContext
  TriageItem *-- Repo
  CodeContext *-- Lines
  FalsePositiveCheck --> LLMClient
  FalsePositiveCheck --> AgentTools
  SeverityScore --> LLMClient
  SeverityScore --> AgentTools
  AgentTools --> CheckoutReader
  AgentTools --> AdapterRegistry
  AgentTools --> InjectionScanner
  AgentTools ..> ToolResult
  FalsePositiveCheck ..> Verdict : returns
  SeverityScore ..> Severity : returns
  Severity *-- Cvss
```

`ContextCollector` builds each item's code, the function around its findings or the lines around them, with the lines an adapter masks still masked, and `InjectionScanner` finds the comments and strings that look like instructions to an AI. `AgentTools` has a scanner too, for the code that its tools return and for the verdict's cited lines, and a `Verdict`'s `injection_lines` are all of these together. `FalsePositiveCheck` asks with the prompt `triage_verdict` and runs the model's `read_file` and `find_definition` requests through `AgentTools`, at most 5 per item. `answered` is false when no model gave an answer that could be used: the verdict is then the check's own `unsure`, the item gets no score, and it is left for the next run. `SeverityScore` asks with the prompt `triage_severity` and scores the vector with `score_v4()` in `backend/app/cvss.py`, and `score_v31()` too when the run asks for v3.1 metrics. Both try the run's models in order, and go to the second only when the first gives no usable answer, or for the check, an unsure one. docs/interfaces.md, Triage API, has the limits of each.

## Report format

A report format turns a `Report` into the text of one exported file. Markdown is the core format, and `default_formats()` also gives `HackerOneFormat` and `BugcrowdFormat` (T4.2, #130), each in `backend/app/reports/formats.py` and registered there without a change to `ReportService`. A report is exported once per format. The fields of `Report` follow the report schema in docs/interfaces.md. `Severity` and `Location` here are the report's own, in `backend/app/reports/models.py`, not the triage stage's.

```mermaid
classDiagram
  class ReportFormat {
    <<interface>>
    +name: str
    +file_extension: str
    +render(report: Report) str
  }
  class MarkdownFormat {
    +name: str
    +file_extension: str
    +render(report: Report) str
  }
  class HackerOneFormat {
    +name: str
    +file_extension: str
    +render(report: Report) str
  }
  class BugcrowdFormat {
    +name: str
    +file_extension: str
    +render(report: Report) str
  }
  class Report {
    +report_id: str
    +finding_ids: tuple~str~
    +title: str
    +summary: str
    +impact: str
    +steps_to_reproduce: tuple~str~
    +fix: str
    +references: tuple~str~
    +severity: Severity
    +locations: tuple~Location~
    +version: int
    +approved_by: str
    +approved_at: datetime
    +status: str
    +exported_at: datetime
    +of(report_id: str, finding_ids: tuple~str~, text: ReportText, status: str, exported_at: datetime)$ Report
  }
  class ReportText {
    +version: int
    +source: str
    +title: str
    +summary: str
    +impact: str
    +steps_to_reproduce: tuple~str~
    +fix: str
    +references: tuple~str~
    +severity: Severity
    +locations: tuple~Location~
    +llm_call_id: str
    +author: str
    +approved_by: str
    +approved_at: datetime
    +created_at: datetime
    +approved: bool
    +with_fields(fields: dict) ReportText
  }
  class Severity {
    +vector: str
    +score: float
    +level: str
  }
  class Location {
    +file: str
    +start_line: int
    +end_line: int
  }
  class FindingContext {
    +finding_ids: tuple~str~
    +states: dict
    +rules: tuple~RuleHit~
    +cwes: tuple~str~
    +locations: tuple~Location~
    +code: tuple~CodeBlock~
    +reasoning: str
    +cited_lines: tuple~Location~
    +severity: Severity
    +justifications: dict
    +injection_suspected: bool
  }
  class ReportService {
    +store: ReportStore
    +client: LLMClient
    +exports_dir: Path
    +formats: dict
    +model: str
    +draft(finding_ids: tuple~str~) Report
    +edit(report_id: str, fields: dict, editor: str, version: int) Report
    +redraft(report_id: str) Report
    +approve_text(report_id: str, version: int, approver: str) Report
    +export(report_id: str, exported_by: str, format: str) str
    +export_check(report_id: str, format: str) list~str~
    +get(report_id: str) Report
    +versions(report_id: str) list~ReportText~
  }
  class ReportStore {
    <<interface>>
    +finding_context(finding_ids: tuple~str~) FindingContext
    +report_for(finding_ids: tuple~str~) str
    +create_report(finding_ids: tuple~str~, text: ReportText) str
    +get_report(report_id: str) StoredReport
    +current_text(report_id: str) ReportText
    +texts(report_id: str) list~ReportText~
    +add_text(report_id: str, text: ReportText, finding_ids: tuple~str~, after: int) ReportText
    +approve_text(report_id: str, version: int, approver: str, at: datetime) ReportText
    +export_refusals(report_id: str, format: str) list~str~
    +mark_exported(report_id: str, version: int, path: str, exported_by: str, at: datetime, format: str)
  }
  class PostgresReportStore {
    +conninfo: str
    +data_dir: Path
  }
  class InMemoryReportStore {
    +set_state(finding_id: str, state: str)
    +change_finding(finding_id: str, fields: dict)
  }
  class StoredReport {
    +report_id: str
    +finding_ids: tuple~str~
    +status: str
    +exported_at: datetime
    +exported_text_version: int
    +export_path: str
    +exported_by: str
    +format: str
    +exports: tuple~StoredExport~
  }
  class StoredExport {
    +format: str
    +path: str
    +exported_by: str
    +exported_at: datetime
    +text_version: int
  }
  class ReportJobs {
    +item(finding_id: str) Item
    +queue_draft(finding_id: str) Item
    +queue_redraft(report_id: str, finding_id: str) DraftJob
  }
  class Item {
    +item_id: str
    +approved: tuple~str~
    +report_id: str
    +job: DraftJob
  }
  class DraftJob {
    +id: str
    +status: str
    +error: str
    +report_id: str
  }
  class ReportError {
    <<exception>>
  }
  class NotApproved {
    <<exception>>
    +reasons: list~str~
  }
  class ReportInvalid {
    <<exception>>
    +problems: list~str~
  }
  class ReportDraftError {
    <<exception>>
  }
  class ReportExported {
    <<exception>>
  }
  class StaleVersion {
    <<exception>>
  }
  class UnknownReport {
    <<exception>>
  }
  class UnknownFormat {
    <<exception>>
  }

  ReportFormat <|.. MarkdownFormat
  ReportFormat <|.. HackerOneFormat
  ReportFormat <|.. BugcrowdFormat
  ReportFormat ..> Report
  Report --> Severity
  Report o-- Location
  ReportText --> Severity
  ReportText o-- Location
  Report ..> ReportText : made from
  ReportService --> ReportFormat
  ReportService --> ReportStore
  ReportService --> LLMClient
  ReportService ..> Report
  ReportService ..> FindingContext
  ReportStore <|.. PostgresReportStore
  ReportStore <|.. InMemoryReportStore
  ReportStore ..> StoredReport
  StoredReport o-- StoredExport
  ReportStore ..> ReportText
  ReportJobs ..> Item
  Item --> DraftJob
  ReportError <|-- NotApproved
  ReportError <|-- ReportInvalid
  ReportError <|-- ReportDraftError
  ReportError <|-- ReportExported
  ReportError <|-- StaleVersion
  ReportService ..> ReportError : raises
  ReportStore ..> UnknownReport : raises
  ReportService ..> UnknownFormat : raises
```

`ReportService.export()` checks that every finding in the report is approved and that a person approved the report's current text, and raises `NotApproved` with every reason otherwise, so nothing leaves Sieve without a person's approval (requirement F5). A text copies the severity and the locations of its findings when it is drafted, and an edit can't change them, so `export()` also raises `NotApproved` when they no longer match the approved findings, for example after a member is rejected or the reviewer edits the severity. The reason asks for a new draft. It writes the file to the exports folder under a temporary name, and gives it its own name only after the store marks the report exported, so an export the store refuses, such as a second click on Export, leaves the first one's file in place. It returns the file's text, and `exported_by` is who exported it. At export, the service saves which version was exported, in which format, and the review that approved each finding (requirement F5, test 4).

`draft()` asks for a report only for approved findings, and `NotApproved` stops a rejected or unreviewed one before any call is made (F6, test 2). It writes the first version of the text through `LLMClient`. The template in `backend/app/llm/prompts/report_draft.md` holds only our instructions. The findings, the code and the verdict go in as data, and the severity and the locations of the report are copied from the finding, never taken from the model's answer. An answer that isn't a complete report, with all six parts, none empty and no code fence left open, raises `ReportDraftError`, and nothing is saved. `LLMClient` caches that answer too, so when the cache gives back an answer that isn't a report, the service asks again with a retry number in the data, and a retry after `ReportDraftError` is a new request. Each `draft()` or `redraft()` sends at most one request to the model. The CWE entry of each of the finding's CWEs is added to the references (F6, test 1). Asking again for the same findings returns the report that exists and makes no call.

`edit()`, when the reviewer changes a part of the text, and `redraft()`, when the reviewer asks for a new draft, each save a new version without an approval, so the text has to be approved again with `approve_text()`. The earlier versions stay. `edit()` changes the six text parts, and raises `ReportInvalid` if the result is not a complete report. A draft and an edit are held to the same limits: a title of at most 200 characters, a summary, impact and fix of at most 10,000 each, at most 30 steps and 30 references of at most 2,000 characters each, and no control character other than tab and line breaks. An edit that changes nothing saves nothing, so it doesn't undo an approval. `redraft()` sends the earlier text and the number of the new draft as data, so it is a different request and the cache can't answer it with the same text. It drafts from the members that are approved at that time, and those become the report's findings, so after a member is rejected or approved or the reviewer edits the severity, a new draft brings the text up to date. The export refuses a member approved after the text was drafted, or one the text was drafted from that is no longer approved, and asks for a new draft. The store checks this again in the export's own transaction, under its locks, so a rejection that lands while the export file is written can't slip through. An edit's CWE check also counts only the members the text was drafted from. `approve_text()` takes the version the reviewer read, and raises `StaleVersion` if a newer one has been saved, so a newer text can't be approved unseen. An exported report is final: `edit()`, `redraft()` and `approve_text()` raise `ReportExported` for it, as the API refuses new edits on a reported finding (docs/finding-states.md).

The store behind the service is an interface. The tests use an in-memory store, and the Postgres store on the tables of docs/database.md implements the same interface. Given the data folder, the Postgres store drafts from the scan's checkout: the lines around the findings and the verdict's cited lines, 20 on each side as in the triage item, with every finding of the scan in those files masked by its adapter first, so a secret Gitleaks found a few lines away stays hidden. Without the data folder, or for a file it can't read, it sends the flagged lines only. HackerOne's format gives the severity as the CVSS v4.0 vector and score with the level HackerOne names. Bugcrowd's finds the VRT entry of the finding's CWE in `reports/vrt.py`, a table generated from Bugcrowd's own CWE mapping by `scripts/build_vrt_table.py`, and gives the entry's priority, or the CVSS level's when the VRT rates the entry as varying or has no entry for the CWE.

A draft calls an LLM, and only the worker has the API keys. So the API makes `ReportService` without a client, for edits, approvals and exports, and `ReportJobs` in `backend/app/reports/jobs.py` queues each draft as a `report_draft` job: `queue_draft()` for the first draft of an approved finding or group, `queue_redraft()` for a new one. An `Item` is the finding or its group, with its approved members, its report and its latest `DraftJob`. The worker runs the job with `run_draft_job()`, which makes a `ReportService` with an `LLMClient` on the first model of the scan's latest triage run and what is left of that run's budget, so a draft's calls are charged to the run.
