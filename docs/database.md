# Database

Sieve keeps its data in one PostgreSQL database, the findings store. This document describes its tables: the scan side (scans, analyzer runs, findings, locations and duplicate groups) and the review side (verdicts, reviews, reports and LLM calls). The findings store and API (T2.3) and the LLM call log (T3.1) create these tables.

## ER diagram

Ali wrote the scan side and Furkan the review side.

```mermaid
erDiagram
  accounts ||--o{ scans : "owns"
  accounts ||--o{ repositories : "added"
  accounts ||--o{ api_keys : "connected"
  scans ||--o{ analyzer_runs : "runs"
  scans ||--o{ findings : "contains"
  analyzer_runs ||--o{ findings : "produced"
  findings ||--o{ locations : "has"
  scans ||--o{ duplicate_groups : "contains"
  duplicate_groups |o--|{ findings : "groups"
  findings |o--o{ findings : "matches an earlier"
  reviews |o--o{ findings : "carried to"
  duplicate_groups ||--o{ duplicate_group_llm_calls : "decided by"
  llm_calls ||--o{ duplicate_group_llm_calls : "decided"
  findings |o--o{ verdicts : "judged in"
  duplicate_groups |o--o{ verdicts : "judged in"
  findings ||--o{ reviews : "reviewed in"
  scans ||--o{ triage_runs : "triaged in"
  jobs |o--o{ llm_calls : "made"
  triage_runs |o--o{ llm_calls : "charged to"
  triage_runs ||--o{ verdicts : "produced"
  verdicts ||--|{ verdict_llm_calls : "decided by"
  llm_calls ||--o{ verdict_llm_calls : "decided"
  findings ||--o{ finding_edits : "edited in"
  verdicts ||--o{ finding_edits : "changed by"
  verdicts |o--o{ reviews : "shown in"
  finding_edits |o--o{ reviews : "decided on"
  findings |o--o{ reports : "reported in"
  duplicate_groups |o--o{ reports : "reported in"
  reports ||--|{ report_texts : "has versions"
  llm_calls |o--o{ report_texts : "drafted"
  reports ||--o{ report_exports : "exported as"
  reports ||--o{ report_findings : "covers"
  findings ||--o{ report_findings : "covered by"
  reviews |o--o{ report_findings : "approved"
  reports ||--o{ poc_guides : "has PoC versions"
  llm_calls |o--o{ poc_guides : "drafted"
  poc_guides ||--o{ poc_checks : "run in"
  jobs |o--o{ poc_checks : "ran"
  program_scopes ||--o{ program_assets : "lists"
  reports ||--o{ submissions : "submitted in"
  program_scopes ||--o{ submissions : "received"
  jobs ||--o| plugin_uploads : "adds"

  scans {
    uuid id PK
    text repo_url
    text commit_sha
    text requested_ref
    text status
    text error
    text_array languages
    text_array plugins
    timestamptz created_at
    timestamptz started_at
    timestamptz finished_at
  }
  analyzer_runs {
    uuid id PK
    uuid scan_id FK
    text plugin
    text adapter
    text image
    text image_digest
    text tool_version
    text rules_version
    text status
    text reason
    int exit_code
    int files_scanned
    int result_count
    int dropped_count
    text sarif_path
    text log_path
    timestamptz started_at
    timestamptz finished_at
  }
  findings {
    uuid id PK
    uuid scan_id FK
    uuid run_id FK
    uuid group_id FK
    uuid matched_finding_id FK
    uuid carried_review_id FK
    bool hidden
    text tool
    text tool_version
    text rule_id
    text rule_description
    text rule_help_uri
    text_array cwe
    text message
    text tool_severity
    numeric tool_score
    text tool_confidence
    text file
    int start_line
    int end_line
    int start_column
    int end_column
    text snippet
    text fingerprint
    bool fingerprint_ambiguous
    text context_hash
    bool suppressed
    text tool_fingerprint
    text language
    jsonb raw
    timestamptz created_at
  }
  locations {
    bigint id PK
    uuid finding_id FK
    text kind
    int position
    text file
    int start_line
    int end_line
    int start_column
    int end_column
    text snippet
    text message
  }
  duplicate_groups {
    uuid id PK
    uuid scan_id FK
    uuid representative_finding_id FK
    text method
    text rule
    numeric similarity
    text reason
    timestamptz created_at
  }
  duplicate_group_llm_calls {
    uuid group_id PK
    uuid llm_call_id PK
  }
  triage_runs {
    uuid id PK
    uuid scan_id FK
    text model
    text second_model
    numeric budget_usd
    numeric cost_usd
    text status
    text error
    timestamptz grouped_at
    timestamptz created_at
    timestamptz finished_at
  }
  llm_calls {
    uuid id PK
    uuid job_id FK
    uuid triage_run_id FK
    text provider
    text model
    text model_version
    text template_name
    text template_version
    jsonb messages
    text response_text
    text stop_reason
    text raw_stop_reason
    jsonb attempts
    int input_tokens
    int output_tokens
    int cache_read_tokens
    int cache_write_tokens
    numeric cost_usd
    int duration_ms
    bool cached
    text cache_key
    numeric temperature
    text effort
    int max_tokens
    text request_id
    text error
    timestamptz created_at
  }
  verdicts {
    uuid id PK
    uuid triage_run_id FK
    uuid finding_id FK
    uuid group_id FK
    text verdict
    text reasoning
    jsonb cited_lines
    bool injection_suspected
    jsonb injection_lines
    text model_version
    text cvss_v4_vector
    numeric cvss_v4_score
    text cvss_v4_level
    jsonb cvss_v4_justifications
    text cvss_v31_vector
    numeric cvss_v31_score
    text cvss_v31_level
    jsonb cvss_v31_justifications
    timestamptz created_at
  }
  verdict_llm_calls {
    uuid verdict_id PK
    uuid llm_call_id PK
    text role
  }
  finding_edits {
    uuid id PK
    uuid finding_id FK
    uuid verdict_id FK
    text editor
    text verdict
    text reasoning
    text cvss_v4_vector
    numeric cvss_v4_score
    text cvss_v4_level
    text note
    timestamptz created_at
  }
  reviews {
    uuid id PK
    uuid finding_id FK
    text decision
    text reviewer
    text comment
    uuid verdict_id FK
    uuid finding_edit_id FK
    timestamptz created_at
  }
  reports {
    uuid id PK
    uuid finding_id FK
    uuid group_id FK
    text status
    text format
    uuid exported_text_id FK
    text export_path
    text exported_by
    timestamptz created_at
    timestamptz exported_at
  }
  report_texts {
    uuid id PK
    uuid report_id FK
    int version
    text source
    uuid llm_call_id FK
    text author
    text title
    text summary
    text impact
    text_array steps_to_reproduce
    text fix
    text_array references
    text cvss_v4_vector
    numeric cvss_v4_score
    text cvss_v4_level
    jsonb locations
    text approved_by
    timestamptz approved_at
    timestamptz created_at
  }
  report_exports {
    uuid report_id PK
    text format PK
    uuid exported_text_id FK
    text export_path
    text exported_by
    timestamptz exported_at
  }
  report_findings {
    uuid report_id PK
    uuid finding_id PK
    uuid review_id FK
  }
  poc_guides {
    uuid id PK
    uuid report_id FK
    int version
    text source
    uuid llm_call_id FK
    text author
    text target
    text_array steps
    jsonb poc
    text approved_by
    timestamptz approved_at
    timestamptz created_at
  }
  poc_checks {
    uuid id PK
    uuid guide_id FK
    uuid job_id FK
    text status
    text reason
    text target
    text target_image
    text target_image_id
    text runner_image
    text runner_image_id
    text log
    timestamptz started_at
    timestamptz finished_at
  }
  program_scopes {
    uuid id PK
    text platform
    text handle
    timestamptz imported_at
  }
  program_assets {
    uuid scope_id PK
    text remote_id PK
    text asset_type
    text identifier
    bool eligible_for_submission
    bool eligible_for_bounty
    text max_severity
    text instruction
  }
  accounts {
    uuid id PK
    text subject UK
    text email
    timestamptz created_at
  }
  repositories {
    text url
    text reason
    timestamptz added_at
  }
  api_keys {
    text provider
    bytea sealed
    text ending
    timestamptz saved_at
  }
  worker_key {
    bytea public_key
  }
  submissions {
    uuid id PK
    uuid report_id FK
    uuid scope_id FK
    text asset_remote_id
    text platform_url
    text remote_id
    text submitted_by
    timestamptz submitted_at
  }
  plugin_uploads {
    uuid id PK
    uuid job_id FK
    text url
    bytea archive
    jsonb manifest
    text name
    text image_id
    text log
    timestamptz created_at
    timestamptz added_at
    timestamptz removed_at
  }
  plugins_off {
    text name PK
    timestamptz turned_off_at
  }
  jobs {
    uuid id PK
    text kind
    text status
    jsonb payload
    text error
    timestamptz created_at
    timestamptz started_at
    timestamptz finished_at
  }
```

`text_array` stands for PostgreSQL's `text[]`, and `bool` for `boolean`, because Mermaid can't show those names. The two keys of `duplicate_group_llm_calls`, `verdict_llm_calls` and `report_findings` together form each table's primary key, and each is also a foreign key. In `program_assets`, `scope_id` and `remote_id` form the primary key, and only `scope_id` is a foreign key. `reports.exported_text_id` points to the report's own text, so the diagram shows that link once, from `reports` to `report_texts`.

## Conventions

- Primary keys are UUIDs made by PostgreSQL with `gen_random_uuid()`, except `locations`, which has many small rows and uses a `bigint` identity.
- Values from a fixed list, such as statuses, are `text` with a `CHECK` constraint. Adding a value then needs only a new constraint, not a new PostgreSQL enum type.
- Times are `timestamptz`, stored in UTC.
- Deleting a finding deletes its locations. Every other foreign key blocks the delete, because reviews and verdicts must never lose the finding they refer to (requirement N3). We don't delete scans in normal use.

## Migrations

The tables, the `finding_states` view and the `export_refusals` function of docs/finding-states.md are created by numbered SQL files in `backend/app/store/migrations/`. `python -m app.store migrate` applies the ones a database doesn't have yet, all in one transaction, and records them in `schema_migrations`. The back end's container runs it before the API starts. We use plain SQL files and a small runner (`app/store/migrate.py`) instead of a tool such as Alembic, because the back end talks to PostgreSQL through psycopg with plain SQL and has no ORM for a tool to build on.

A change to a table is a new migration file with the next number. Never edit a migration that is on main, because databases that already have it won't run it again.

The unique keys `analyzer_runs (scan_id, plugin)` and `locations (finding_id, kind, position)` also serve the `(scan_id)` and `(finding_id)` lookups in the index table below, so those two have no index of their own.

The store's tests in `backend/tests` run against PostgreSQL when `SIEVE_TEST_DATABASE_URL` is set, as described in docs/llm-provider.md, "Tests". It has to be a throwaway server and not only a throwaway database, because the tests set the password of the role `sieve_app`, which belongs to the whole server. Each test run migrates a schema of its own and drops it at the end. CI runs them on PostgreSQL 17.

## Accounts

Several people can share one Sieve, such as the team's on AWS (docs/deployment.md). Each has an account with scans, findings, reviews, reports, plug-ins, repositories and API keys of their own, and nobody sees anyone else's. PostgreSQL keeps them apart, not the queries:

- Every table except `accounts` and `worker_key` has a column `account_id`, which the diagram and the tables below leave out. It is `NOT NULL`, references `accounts`, and fills itself in with the account that the connection works for.
- A connection for one account is made with `for_account()` (`backend/app/store/accounts.py`). It takes the role `sieve_account` and sets `sieve.account` to the account's ID. For that role, a row-level security policy on each table hides the rows of every other account and refuses to write any, whatever a query asks for. So a query that forgets the account finds nothing of someone else's, and a connection in that role that names no account finds nothing at all.
- The API makes such a connection for every request, for the person whom the login proxy names in it. The worker claims jobs of every account, in the order they were queued, and then does each one with connections for its account.
- The `finding_states` and `poc_status` views have `security_invoker` set. Otherwise a view reads its tables with the rights of its owner, which no policy holds back.
- On a laptop, the user in `DATABASE_URL` owns the tables, so the policies don't hold it back. The migrations, the worker's queue and the commands such as `python -m app.triage` use it. What they write without an account belongs to the account with the ID `00000000-0000-0000-0000-000000000000`.
- On AWS, only the migrations log in as the owner, who is also the superuser of the database. The API and the worker log in as `sieve_app`, a role that owns nothing, and take `sieve_account` from there. By itself, `sieve_app` can sign people in, hand out the jobs of every account and end what a stopped worker left unfinished, and it reads only the columns that this takes. So nothing that goes wrong in the API can change the tables or their policies. The worker could still get at the owner through the Docker socket (docs/architecture.md, On AWS). `python -m app.store migrate` lets `sieve_app` log in with the password in `SIEVE_APP_PASSWORD`, if there is one.

Without a login (`SIEVE_ACCOUNTS` isn't `on`), that one is the only account, and everything works as before there were accounts. A Sieve that gets a login later can give everything it has to one person: `python -m app.store adopt <ID at the login> --email <address>`. What the person has of the same already, such as a plug-in with the same name, stays as it is. docs/deployment.md, Upgrading to accounts, has the steps for the instance on AWS.

`tests/test_accounts.py` checks that every table and view follows these rules, also one that a later migration adds, and asks every endpoint for what belongs to someone else. The tests of the queue and of the way from a scan to its exported report run with both logins.

### accounts

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `subject` | text | yes | the person's ID at the login, the `sub` of their token, unique. Empty only for the account without a login. |
| `email` | text | yes | their address at the login, as of their last visit |
| `created_at` | timestamptz | no | when they came for the first time |

### repositories

The repositories that an account added by their link on GitHub, which it may scan as well as those of the scope file (requirement F2). The primary key is `(account_id, url)`.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `url` | text | no | the repository's URL, normalized as in the scope check |
| `reason` | text | no | why the person may scan it, which they give with the link |
| `added_at` | timestamptz | no | when it was added last |

### api_keys

The LLM API keys that an account connected (docs/llm-provider.md, Keys of an account), one per provider. The primary key is `(account_id, provider)`.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `provider` | text | no | the provider's name in models.json |
| `sealed` | bytea | no | the key, encrypted for the worker |
| `ending` | text | no | the last four characters of the key, which is all that Sieve shows of it |
| `saved_at` | timestamptz | no | |

### worker_key

One row, which the worker writes when it starts.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `public_key` | bytea | no | what the API encrypts API keys with. Only the worker has the secret that opens them, `SIEVE_KEYS_SECRET`. |

## Scan side

### scans

One row per scan of one commit of one repository.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `repo_url` | text | no | the repository URL, normalized as in the scope file check (requirement F2), or `eval:benchmark-java/<run>` or `eval:benchmark-python/<run>` for an evaluation run of a neutral Benchmark copy (docs/evaluation.md) |
| `commit_sha` | text | yes | the full 40-character commit hash that was scanned. Empty until the worker has cloned the repository, because the API can't resolve a branch, tag or short hash without going online. |
| `requested_ref` | text | yes | what the researcher asked for, if it wasn't a full commit hash: a branch, a tag or a short hash |
| `status` | text | no | `queued` when created, `running` once the worker starts it, then `completed`, `partial` or `failed` by the rules in docs/interfaces.md |
| `error` | text | yes | why the scan failed, for example a clone error or a commit that isn't on a branch or tag of the repository |
| `languages` | text[] | no | the languages found in the checkout, which decide the plug-ins to run. Empty until the checkout is done. |
| `plugins` | text[] | yes | the analyzer plug-ins the scan asked for, by name (`plugins` in `POST /scans`). The worker runs those of them that read the languages of the checkout, and fails the scan when none does. Null runs every plug-in for those languages, and an empty list is refused. |
| `created_at` | timestamptz | no | when the scan was requested |
| `started_at` | timestamptz | yes | when the worker started it |
| `finished_at` | timestamptz | yes | when its last plug-in run ended |

A check constraint requires `commit_sha` or `requested_ref` to be filled. A scan that the scope check refuses is never created, so every row here is a repository from the scope file or one that its account added by its link, except the evaluation runs that `python -m app.store load-sarif` stores under an `eval:` URL. Each evaluation run has a label of its own in the URL, so the matching of repeated scans by `repo_url` doesn't carry reviews from one run to the next.

### analyzer_runs

One row per plug-in run in a scan. This table is not one of the eight in the proposal, but the plug-in contract needs it: it records the tool and rules versions of every scan (requirement F1) and why a run failed. The `PluginRun` class in docs/class-diagrams.md maps to it.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, the `run_id` of findings |
| `scan_id` | uuid | no | the scan, references `scans` |
| `plugin` | text | no | the plug-in's name from its manifest, such as `semgrep` |
| `adapter` | text | no | the adapter that made the run's findings, from the manifest. It also masks their lines wherever the code is shown, so it is kept with the run, and the findings of a plug-in that was removed can still be read. |
| `image` | text | no | the image name and tag from the manifest |
| `image_digest` | text | yes | the digest of the image that ran. Empty when the image couldn't be found, which ends the run as `runner_error`. |
| `tool_version` | text | no | from the manifest |
| `rules_version` | text | no | from the manifest |
| `status` | text | no | `pending`, `building`, `running`, `succeeded`, `skipped`, `failed` or `timed_out` |
| `reason` | text | yes | for failed runs: `exit_code`, `missing_sarif`, `nothing_scanned`, `invalid_sarif`, `out_of_memory`, `build_failed`, `runner_error` or `interrupted` |
| `exit_code` | integer | yes | the container's exit code, empty while running and after a timeout |
| `files_scanned` | integer | yes | the number of files the tool scanned, from `scan-info.json` |
| `result_count` | integer | yes | the number of results in the SARIF file |
| `dropped_count` | integer | no | results the adapter didn't turn into findings, for the reasons in docs/finding-format.md. Default 0. Written together with the run's findings. |
| `sarif_path` | text | yes | where the SARIF file is in the `sieve-data` volume |
| `log_path` | text | yes | where the run's log is in the `sieve-data` volume |
| `started_at` | timestamptz | yes | |
| `finished_at` | timestamptz | yes | |

Each plug-in runs at most once per scan: `(scan_id, plugin)` is unique. Scanning again means a new scan.

### findings

One row per finding, in the format of docs/finding-format.md. Each field of that format has a column here with the same name, except for these:

- `finding_id` is `id`.
- The primary location is stored in the columns `file`, `start_line`, `end_line`, `start_column`, `end_column` and `snippet`, because almost every query filters or sorts by it. Related locations and data-flow steps are in `locations`.
- `group_id`, `matched_finding_id`, `carried_review_id` and `hidden` are added by deduplication.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `scan_id` | uuid | no | the scan, references `scans` |
| `run_id` | uuid | no | the plug-in run that produced it, references `analyzer_runs` |
| `group_id` | uuid | yes | its duplicate group, references `duplicate_groups` together with `scan_id`, so a finding can only join a group of its own scan. Empty when the finding has no duplicates, so it is a triage item on its own. |
| `matched_finding_id` | uuid | yes | the latest earlier finding of the same repository with the same fingerprint, references `findings`. Set by deduplication. Whether that match lets the new finding be hidden is decided by the rules in docs/finding-format.md, "When a finding is hidden". |
| `carried_review_id` | uuid | yes | the earlier review that applies to this finding, references `reviews`: the latest review of any earlier finding of the same repository with the same fingerprint. Set by deduplication. Empty when no earlier finding was reviewed. |
| `hidden` | boolean | no | true when the rules in docs/finding-format.md let `carried_review_id` decide the finding, so it stays out of the review queue. When false and `carried_review_id` is set, the review screen shows the earlier decision as a suggestion. |
| `tool` | text | no | the plug-in's name |
| `tool_version` | text | no | from the plug-in run's manifest |
| `rule_id` | text | no | |
| `rule_description` | text | yes | |
| `rule_help_uri` | text | yes | |
| `cwe` | text[] | no | CWE IDs such as `CWE-89`, sorted. Can be an empty array. |
| `message` | text | no | |
| `tool_severity` | text | no | `error`, `warning`, `note` or `none` |
| `tool_score` | numeric(3,1) | yes | from 0.0 to 10.0 |
| `tool_confidence` | text | yes | `high`, `medium` or `low` |
| `file` | text | no | path relative to the repository root |
| `start_line` | integer | no | starts at 1 |
| `end_line` | integer | no | at least `start_line` |
| `start_column` | integer | yes | starts at 1 |
| `end_column` | integer | yes | |
| `snippet` | text | yes | the flagged code. For Gitleaks, the flagged lines replaced by `REDACTED`. |
| `fingerprint` | text | no | computed as in docs/finding-format.md, such as `v1:418dc3c913dc63ec1ee12209f03b55f1` |
| `fingerprint_ambiguous` | boolean | no | true when another finding in the same run has the same rule, file and flagged code |
| `context_hash` | text | no | the hash of the code around the finding, such as `c1:a5b7da088c06eb2371e6939f52ee1e61` |
| `suppressed` | boolean | no | true when the scanned code asked the tool to ignore this result |
| `tool_fingerprint` | text | yes | the tool's own fingerprint, when it is stable |
| `language` | text | yes | `python`, `java`, `javascript`, `typescript`, `html` or `other` |
| `raw` | jsonb | no | the SARIF result the finding came from |
| `created_at` | timestamptz | no | |

`(scan_id, fingerprint)` is unique: the fingerprint includes the tool, and the occurrence number in it keeps two identical results apart. `(id, group_id)` is unique too, so that `duplicate_groups` can check its representative (below).

To decide whether a new finding can be hidden, deduplication looks up the latest review of any earlier finding with the same fingerprint in a scan of the same `repo_url`, not only in the previous scan. So a finding that was hidden in the second scan, and therefore never reviewed there, still counts as reviewed in the third. That review can belong to an older finding than `matched_finding_id`, which is why it is stored on its own in `carried_review_id`, together with the decision in `hidden`. Both are fixed when the finding is imported, so a later review of the earlier finding doesn't change them. The lookup uses the `findings (fingerprint)` and `scans (repo_url, created_at)` indexes.

### locations

The related locations and the data-flow steps of a finding. The primary location is in `findings`.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | bigint | no | primary key |
| `finding_id` | uuid | no | the finding, references `findings`. Deleted with the finding. |
| `kind` | text | no | `related` or `flow_step` |
| `position` | integer | no | the order within its kind, starting at 1. For a data-flow step, this is its `step`. |
| `file` | text | no | path relative to the repository root |
| `start_line` | integer | no | |
| `end_line` | integer | no | |
| `start_column` | integer | yes | |
| `end_column` | integer | yes | |
| `snippet` | text | yes | |
| `message` | text | yes | what the tool says about this step or location |

`(finding_id, kind, position)` is unique.

### duplicate_groups

One row per group of findings in one scan that describe the same issue. Each group records how it was formed (requirement F3, test 2). A finding is in at most one group.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, the triage item's `item_id` for a group (docs/interfaces.md) |
| `scan_id` | uuid | no | the scan, references `scans` |
| `representative_finding_id` | uuid | yes | the finding the review screen shows first. It references `findings (id, group_id)` together with the group's own `id`, so the representative must be a member of this group. The check is deferred to the end of the transaction, because the group and its members' `group_id` are written together. |
| `method` | text | no | `rule`, `similarity` or `llm`: the last step that changed the group |
| `rule` | text | yes | for `rule`: the rule that matched, `same_function_related_cwe` or `nearby_lines_related_cwe` (`backend/app/dedup/rules.py`). Kept when a later step adds to the group. |
| `similarity` | numeric(4,3) | yes | for `similarity`: the text-similarity score that put the findings together, from 0 to 1. Kept when the LLM step adds to the group. |
| `reason` | text | no | one sentence a reviewer can read, such as "Same function and related CWEs (CWE-77 and CWE-78)" |
| `created_at` | timestamptz | no | |

Constraints:

- `(id, scan_id)` is unique, and `findings (group_id, scan_id)` references it, so a group's members all come from the group's scan.
- A check constraint requires `rule` for `method = 'rule'` and `similarity` for `method = 'similarity'`.
- "At least two findings" and "at least one LLM call for `method = 'llm'`" can't be check constraints. The deduplication code enforces them, and writes a group and its members in one transaction.

More than one step can form a group: text similarity can add a finding to a group of the rules, and the LLM step can join two groups (docs/interfaces.md, Triage API, Steps). `method` is then the last step that changed the group. `rule` stays set when the rules formed part of it, `similarity` holds the score of a text-similarity join when there was one, and `duplicate_group_llm_calls` links the group to every call behind it.

We tested these keys on PostgreSQL 17: a member from another scan and a representative from outside the group are both rejected, and a valid group commits.

Repeated scans are not handled with groups. A finding from a later scan points to an earlier one through `findings.matched_finding_id`.

Hidden findings are not grouped. An earlier review decides them, so they are not triaged.

### duplicate_group_llm_calls

The LLM calls that decided a group with `method = 'llm'`. A decision can take more than one call, for example when the run's model is unsure and its second model is asked (requirement N3, test 1).

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `group_id` | uuid | no | references `duplicate_groups` |
| `llm_call_id` | uuid | no | references `llm_calls` |

`(group_id, llm_call_id)` is the primary key.

### jobs

The queue of background jobs (docs/architecture.md, deployment view). Like `analyzer_runs`, it is not one of the eight tables in the proposal.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, returned by the API when it starts a job |
| `kind` | text | no | `scan`, `triage`, `report_draft`, `poc_guide`, `poc_check`, `plugin_add` or `plugin_remove` |
| `status` | text | no | `queued`, `running`, `succeeded` or `failed` |
| `payload` | jsonb | no | only IDs: `{"scan_id": "..."}` for a scan, `{"triage_run_id": "..."}` for a triage, `{"item_id": "...", "finding_ids": ["..."]}` for a first report draft and `{"item_id": "...", "report_id": "..."}` for a new one, where `item_id` is the group's ID, or the finding's without a group, `{"report_id": "..."}` for a PoC guide or a PoC check (docs/poc.md), and `{"upload_id": "..."}` for adding a plug-in or removing its image. Never image names, paths or flags (docs/architecture.md). |
| `error` | text | yes | why the job failed |
| `created_at` | timestamptz | no | |
| `started_at` | timestamptz | yes | |
| `finished_at` | timestamptz | yes | |

A job's status only says whether the worker finished it. A triage run's budget, its cost and whether it stopped at the budget are in `triage_runs` on the review side, so a triage that stops at its budget is a `succeeded` job whose run has the status `stopped_at_budget`. The column that points to that run is called `triage_run_id`, never `run_id`, which in `findings` means the plug-in run.

When the worker starts, it marks every job still `running` as `failed` with the error `interrupted`, together with that job's scan and the scan's unfinished plug-in runs (docs/architecture.md). Only a `plugin_remove` job is `queued` again.

### plugin_uploads

One row per plug-in added through Sieve, from GitHub, GitLab or a zip file (docs/interfaces.md, Adding and removing a plug-in). The plug-ins in the plugins folder have no row. The row stays when the plug-in is removed, and nothing refers to it from a scan, so earlier scans keep their runs and findings.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, the `upload_id` in the payload of its jobs |
| `job_id` | uuid | no | the `plugin_add` job, references `jobs`. Until the plug-in is added, the job's status and error say how far it is, or why it was refused. |
| `url` | text | yes | the page of the plug-in's folder at a commit on GitHub or GitLab, with the full commit hash. Empty for a zip file. |
| `archive` | bytea | yes | the zip file, at most 5 MB. The API writes it, because it can't write to `sieve-data`, and the worker empties it when the job ends. |
| `manifest` | jsonb | yes | `plugin.toml`. Empty until it has passed the checks. |
| `name` | text | yes | the name in `manifest`, which PostgreSQL fills in |
| `image_id` | text | yes | the ID of the image the worker built, so that only this image is removed with the plug-in |
| `log` | text | yes | the last 20,000 bytes of the build's output |
| `created_at` | timestamptz | no | |
| `added_at` | timestamptz | yes | when the image was built. From then on, scans can run the plug-in. |
| `removed_at` | timestamptz | yes | when it was removed |

`name` is unique among an account's plug-ins that are added and not removed. Check constraints require the manifest and the image for an added plug-in, and `added_at` for a removed one.

### plugins_off

The plug-ins turned off, whether they were uploaded or are in the plugins folder. No scan runs them. Removing an uploaded plug-in removes its row here too.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `name` | text | no | the plug-in's name. The primary key is `(account_id, name)`. |
| `turned_off_at` | timestamptz | no | |

Migration `0011_plugins.sql` creates both tables, adds `plugin_add` and `plugin_remove` to the kinds of `jobs`, and adds `adapter` to `analyzer_runs`.

## Review side

These tables hold everything that happens after a scan: the triage runs, the AI's verdicts and severities, the LLM calls behind them, the reviewer's edits and decisions, and the reports. They are shaped around what the review screen shows (docs/ui-mockups.md) and the states in docs/finding-states.md. A finding's state is not a column: it follows from these tables, and docs/finding-states.md gives the rules and a SQL view that computes it.

What the AI produced is never overwritten. A reviewer's change goes into its own row next to the original, so both stay (requirement F5), and every AI decision links to the calls that produced it (requirement N3).

Like `analyzer_runs` and `jobs`, six of these tables are not among the eight in the proposal: `triage_runs`, `verdict_llm_calls`, `finding_edits`, `report_texts`, `report_exports` and `report_findings`. Each one stores something a requirement asks for, given in its section.

### triage_runs

One row per triage run of a scan: the `TriageRun` of docs/interfaces.md. It holds the run's budget, so a run stops when its limit is reached (requirement N1). Its triage job points to it with `triage_run_id` in the job's `payload` (`jobs`, above).

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `scan_id` | uuid | no | the scan, references `scans` |
| `model` | text | no | the model that checks every item |
| `second_model` | text | yes | the model that decides the items the first leaves unsure, or that it answers in a way that can't be used. Empty for a run with one model. |
| `budget_usd` | numeric(10,4) | no | the most the run may spend. Greater than 0. |
| `cost_usd` | numeric(10,4) | no | the cost so far, the sum of its calls' `cost_usd`. Default 0. A check constraint keeps it at 0 or more, with no upper check: a call can cost more than the worst case the budget reserved for it, so the run can end up over its limit by the difference, and the budget then refuses every further call. When the run ends, this is its total cost (requirement N1, test 1). |
| `status` | text | no | `running`, `finished`, `stopped_at_budget`, or `failed` for a run that an error other than its budget stopped, such as a provider error |
| `error` | text | yes | why a `failed` run stopped. A check constraint keeps it set for a failed run and empty for any other. |
| `grouped_at` | timestamptz | yes | when the group step finished. From then on, the scan's findings are past `new`. |
| `created_at` | timestamptz | no | |
| `finished_at` | timestamptz | yes | |

A run that stops at its budget or fails keeps the results it saved. The next run of the same scan picks up the items without a verdict. Migration 0005 renamed `cheap_model` and `strong_model`, which were named for a cheaper model asked first, after the pilot triage chose one model for every item (docs/evaluation.md, The two models).

Report drafts are charged to the latest triage run of the finding's scan, so the same budget limits them: when it has run out, no draft is created and the approval stays saved (docs/sequences.md, approval and export).

### llm_calls

Every call that goes through `LLMClient`: triage, severity, deduplication and report drafts. Migration `0002_llm_calls.sql` creates this table, which the LLM client (#34) used to create on its own, and `CallLog.record()` writes one row per call and returns its `id`, the call ID that verdicts and groups link to (requirement N3). The columns below are those of `0002_llm_calls.sql`, plus `triage_run_id`, the only one the review side adds, in `0003_review_side.sql`.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, the call ID |
| `job_id` | uuid | yes | the job that made the call, references `jobs` |
| `triage_run_id` | uuid | yes | the run whose budget the call is charged to, references `triage_runs`: the triage run itself, or for a report draft the latest triage run of the finding's scan. Empty for calls outside a run, such as the smoke test. Not called `run_id`, because `findings.run_id` is the plug-in run. Added by `0003_review_side.sql`. |
| `provider` | text | no | the provider's `name`, such as `anthropic` or `openai` |
| `model` | text | no | the model that was asked for |
| `model_version` | text | yes | the exact model version the API answered with |
| `template_name` | text | yes | the prompt template, such as the false-positive or the severity template |
| `template_version` | text | yes | the first 12 hex characters of the SHA-256 of the template file. A new version also changes the cache key, because the template text is in the system message. |
| `messages` | jsonb | no | the rendered messages, as sent. Code is only inside the marked data block (requirement N4). |
| `response_text` | text | yes | the text of the answer |
| `stop_reason` | text | yes | `complete`, `max_tokens`, `refusal` or `other` |
| `raw_stop_reason` | text | yes | the provider's own value for it |
| `attempts` | jsonb | no | each model run behind the answer, with its model and tokens: one normally, and two when a Claude refusal fallback answered (docs/llm-provider.md, "Claude refusal fallbacks"). Empty for a cache hit. Retries are not logged. Default empty list. |
| `input_tokens`, `output_tokens` | integer | no | default 0 |
| `cache_read_tokens`, `cache_write_tokens` | integer | no | prompt caching at the provider, default 0 |
| `cost_usd` | numeric(14,8) | no | the actual cost charged to the budget. Default 0. A call answered from Sieve's own cache costs nothing. |
| `duration_ms` | integer | no | default 0 |
| `cached` | boolean | no | true when the answer came from Sieve's response cache. A cached call is still logged, so a run replayed from the cache links its verdicts to calls too (requirement N6, test 3). |
| `cache_key` | text | no | the hash `LLMClient` looks up in the cache |
| `temperature` | numeric(3,2) | yes | from the request |
| `effort` | text | yes | the reasoning effort, for models that take one |
| `max_tokens` | integer | no | from the request, also used for the worst-case cost that `Budget.reserve()` checks |
| `request_id` | text | yes | the provider's ID of the request |
| `error` | text | yes | why the call failed. Empty when it succeeded. |
| `created_at` | timestamptz | no | |

API keys are never stored here (docs/data-flow.md). `duplicate_group_llm_calls` on the scan side references this table.

### verdicts

The result of triage for one triage item: the false-positive check and the severity score together, as the triage agent saves them (docs/sequences.md), with their links in `verdict_llm_calls`, in one transaction (`save_verdict()` in `backend/app/triage/run.py`). A triage item is one finding or one duplicate group, so a verdict has exactly one of `finding_id` and `group_id`. A group's verdict applies to all its members.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `triage_run_id` | uuid | no | the run that produced it, references `triage_runs` |
| `finding_id` | uuid | yes | the finding, for an item that is one finding. References `findings`. |
| `group_id` | uuid | yes | the group, for an item that is a duplicate group. References `duplicate_groups`. |
| `verdict` | text | no | `true_positive`, `false_positive` or `unsure` |
| `reasoning` | text | no | why, in a few sentences a reviewer can check |
| `cited_lines` | jsonb | no | the code the reasoning relies on: a list of `{"file", "start_line", "end_line"}`, at least one (requirement F4). The review screen highlights these lines. |
| `injection_suspected` | boolean | no | true when the code behind the verdict has comments or strings that look like instructions to an AI: the item's code, what the agent's tools returned, or the cited lines. The review screen shows a warning (requirement N4). |
| `injection_lines` | jsonb | no | the comments or strings that set the flag, as a list of `{"file", "start_line", "end_line"}`, so the review screen can mark them. They can be in other files than the finding. Empty list when the flag is false. |
| `model_version` | text | no | the exact version of the model that gave the final verdict |
| `cvss_v4_vector` | text | no | the CVSS v4.0 base vector, such as `CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| `cvss_v4_score` | numeric(3,1) | no | computed from the vector with FIRST's algorithm, never chosen by the LLM. From 0.0 to 10.0. |
| `cvss_v4_level` | text | no | `none`, `low`, `medium`, `high` or `critical`, from the score |
| `cvss_v4_justifications` | jsonb | no | one line for each of the 11 base metrics, keyed `AV`, `AC`, `AT`, `PR`, `UI`, `VC`, `VI`, `VA`, `SC`, `SI` and `SA`. A check constraint requires all 11 keys. |
| `cvss_v31_vector`, `cvss_v31_score`, `cvss_v31_level`, `cvss_v31_justifications` | text, numeric(3,1), text, jsonb | yes | the same for CVSS v3.1. Filled only in evaluation runs, for CVEs that only have a v3.1 vector. Either all four are set or none. |
| `created_at` | timestamptz | no | |

A new triage of the same item adds a new row, and the latest one counts. The review screen shows the latest verdict of the finding, or of its group.

### verdict_llm_calls

The LLM calls behind each verdict: the false-positive check, any tool calls and the second model's answer, and the severity call that chose the metrics. Requirement N3 needs every verdict and every metric choice to link to its calls.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `verdict_id` | uuid | no | references `verdicts` |
| `llm_call_id` | uuid | no | references `llm_calls` |
| `role` | text | no | `verdict` for the false-positive check, its tool calls and the second model's answer, or `severity` for the call that chose the CVSS metrics. Like `duplicate_group_llm_calls`, so N3, test 1 can list the calls of each part. |

`(verdict_id, llm_call_id)` is the primary key. "Every verdict has at least one call" can't be a constraint, because a verdict and its links are written in one transaction. The triage agent enforces it, and this query is the check of requirement N3, test 2. It must return no rows:

```sql
select v.id from verdicts v
where not exists (select 1 from verdict_llm_calls l where l.verdict_id = v.id);
```

### finding_edits

A reviewer's changes to a finding before deciding on it: a different verdict, better reasoning or a different severity. The AI's original stays in `verdicts`, so both are kept (requirement F5). Each save is a new row, and the latest one counts.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `finding_id` | uuid | no | the finding, references `findings` |
| `verdict_id` | uuid | no | the AI verdict that was edited, references `verdicts` |
| `editor` | text | no | who saved it |
| `verdict` | text | yes | the reviewer's verdict, if it differs from the AI's |
| `reasoning` | text | yes | the reviewer's reasoning, if it differs |
| `cvss_v4_vector` | text | yes | the reviewer's vector, if it differs |
| `cvss_v4_score` | numeric(3,1) | yes | computed from the reviewer's vector by the same calculator |
| `cvss_v4_level` | text | yes | from that score |
| `note` | text | yes | why the reviewer changed it |
| `created_at` | timestamptz | no | |

Check constraints: at least one of `verdict`, `reasoning` and `cvss_v4_vector` is set, and the three CVSS columns are set together or not at all.

### reviews

One row per decision of the reviewer on a finding. Rows are never changed or deleted. Requirement F5 counts a finding as approved when its latest review approves it and covers its latest edit.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `finding_id` | uuid | no | the finding, references `findings` |
| `decision` | text | no | `approve` or `reject` |
| `reviewer` | text | no | who decided. Sieve has one user, the researcher, so there is no users table. |
| `comment` | text | yes | the reviewer's note, such as why a finding was rejected |
| `verdict_id` | uuid | yes | the AI verdict shown when the reviewer decided, references `verdicts`. Empty only if the finding had no verdict, for example a decision on a finding that deduplication hid, since hidden findings aren't triaged. |
| `finding_edit_id` | uuid | yes | the latest edit when the reviewer decided, references `finding_edits`. Empty when there was no edit. An edit saved after this review undoes the approval (docs/finding-states.md). |
| `created_at` | timestamptz | no | |

A group's members are reviewed one by one, so the reviewer can reject a member that deduplication put in the wrong group. The review screen can offer one button that writes a review for each member.

### reports

One report for one triage item: an approved finding, or the approved members of a duplicate group. Its text is in `report_texts`, and the findings it covers are in `report_findings`.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, the `report_id` of the report schema (docs/interfaces.md) |
| `finding_id` | uuid | yes | the finding, for a report on one finding. References `findings`. |
| `group_id` | uuid | yes | the group, for a report on a duplicate group. References `duplicate_groups`. |
| `status` | text | no | `draft` or `exported` |
| `format` | text | no | the `name` of the format of the first export. Default `markdown`. |
| `exported_text_id` | uuid | yes | the text version of the first export, references `report_texts` together with `id`, so it must be one of this report's own versions |
| `export_path` | text | yes | the file of the first export, written in `./exports` |
| `exported_by` | text | yes | who made the first export |
| `created_at` | timestamptz | no | |
| `exported_at` | timestamptz | yes | when the first export happened |

Check constraints: exactly one of `finding_id` and `group_id` is set, and `exported_at`, `exported_text_id`, `export_path` and `exported_by` are set exactly when `status` is `exported`.

The first export sets the status to `exported`, which locks the text and makes the findings `reported` (docs/finding-states.md). The fields above describe that first export. Every export, the first included, has a row in `report_exports`.

### report_texts

Every version of a report's text. The report service writes version 1 from the LLM's draft, and each edit or new draft adds a version. A person approves one version: approving it sets `approved_by` and `approved_at` on that row. A new version has no approval, so drafting again or editing after an approval undoes it (requirement F5, test 2). The LLM's text stays as an earlier version next to the reviewer's (F5, test 4).

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `report_id` | uuid | no | references `reports` |
| `version` | integer | no | 1, 2, 3 and so on. `(report_id, version)` is unique, and the highest version is the current text. |
| `source` | text | no | `llm_draft` or `reviewer_edit` |
| `llm_call_id` | uuid | yes | the call that drafted it, references `llm_calls`. Set exactly when `source` is `llm_draft`. |
| `author` | text | yes | the reviewer who edited it. Set exactly when `source` is `reviewer_edit`. |
| `title` | text | no | the vulnerability type and where it is |
| `summary` | text | no | two or three sentences on what is wrong and where |
| `impact` | text | no | what an attacker can do |
| `steps_to_reproduce` | text[] | no | numbered steps, at least one |
| `fix` | text | no | the change that removes the issue |
| `references` | text[] | no | URLs, at least the CWE entry (requirement F6) |
| `cvss_v4_vector` | text | no | the severity in the report: the verdict's, or the reviewer's edit |
| `cvss_v4_score` | numeric(3,1) | no | |
| `cvss_v4_level` | text | no | |
| `locations` | jsonb | no | the affected code, a list of `{"file", "start_line", "end_line"}`, at least one |
| `approved_by` | text | yes | who approved this version of the text |
| `approved_at` | timestamptz | yes | when. Set together with `approved_by`. |
| `created_at` | timestamptz | no | |

`references` is a reserved word in SQL, so the column is written `"references"` in queries.

### report_exports

The files a report was exported as, one per format (requirement S2). Exporting a report in HackerOne's format doesn't use up its Markdown export, so a researcher can send the same approved text to each platform. The text can't change after the first export, so every row points to the same version.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `report_id` | uuid | no | references `reports` |
| `format` | text | no | the report format's `name`: `markdown`, `hackerone` or `bugcrowd` |
| `exported_text_id` | uuid | no | the text version that was exported, references `report_texts` together with `report_id` |
| `export_path` | text | no | the file written in `./exports` |
| `exported_by` | text | no | who exported it |
| `exported_at` | timestamptz | no | |

`(report_id, format)` is the primary key, so a format is exported once. Migration `0007_report_exports.sql` creates the table and fills it from the reports that were exported before.

### report_findings

The findings a report covers. For a group, these are the members whose latest review approves them. A rejected member is left out (requirement F5).

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `report_id` | uuid | no | references `reports` |
| `finding_id` | uuid | no | references `findings` |
| `review_id` | uuid | yes | the review that approved the finding when the report was exported, references `reviews`. Filled at export, so every exported report links to the reviews behind it (F5, test 4). |

`(report_id, finding_id)` is the primary key.

### poc_guides

Every version of a report's PoC guide (docs/poc.md, requirement S1), like `report_texts`: the PoC service writes a version from the LLM's draft or from the reviewer's hand, and a person approves a version before its PoC runs in the sandbox or goes into the export. A new version has no approval.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `report_id` | uuid | no | references `reports` |
| `version` | integer | no | 1, 2, 3 and so on. `(report_id, version)` is unique, and the highest version is the current guide. |
| `source` | text | no | `llm_draft` or `reviewer_edit` |
| `llm_call_id` | uuid | yes | the call that drafted it, references `llm_calls`. Set exactly when `source` is `llm_draft`. |
| `author` | text | yes | the reviewer who wrote it. Set exactly when `source` is `reviewer_edit`. |
| `target` | text | no | the name of the local copy in `backend/app/poc/targets.toml` that the PoC runs against |
| `steps` | text[] | no | the steps a person follows, at least one |
| `poc` | jsonb | no | the PoC the sandbox runs: `requests` and `success` (docs/poc.md) |
| `approved_by` | text | yes | who approved this version |
| `approved_at` | timestamptz | yes | when. Set together with `approved_by`. |
| `created_at` | timestamptz | no | |

### poc_checks

Every run of a guide's PoC in the sandbox. A row is written when the run ends, and the job says whether one is waiting or running.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key, also in the names of the run's Docker network and containers |
| `guide_id` | uuid | no | the version that ran, references `poc_guides` |
| `job_id` | uuid | yes | the `poc_check` job, references `jobs`. Empty for a check run from the command line. |
| `status` | text | no | `verified`, `not_verified`, or `error` when the PoC couldn't run to its end, such as a missing image or a target that didn't start |
| `reason` | text | no | why, such as the marker the last answer contained |
| `target` | text | no | the local copy's name in `targets.toml` |
| `target_image`, `target_image_id` | text | no, yes | the image as `targets.toml` names it, and the ID of the local image that ran |
| `runner_image`, `runner_image_id` | text | no, yes | the same for the PoC container's image |
| `log` | text | no | the PoC container's output, then the last 100 lines of the target's |
| `started_at`, `finished_at` | timestamptz | no | |

The view `poc_status` gives each finding of `report_findings` the latest check of its report's latest guide, with `status` and `finished_at`. A finding with no row there is not checked. The review queue and the finding detail read it.

Migration `0008_poc.sql` creates both tables and the view, and adds `poc_guide` and `poc_check` to the kinds of `jobs`.

## Platform side (stretch)

The scope of a bug bounty program, imported through the HackerOne Hacker API for requirement S3 (T5.3, #132), and the reports submitted to the mock platform server for S4 (T5.4, #133). docs/platform.md describes the import, the scope check and the submission. The researcher's API token is not stored anywhere in the database.

### program_scopes

One row per imported program.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `platform` | text | no | `hackerone` |
| `handle` | text | no | the program's handle on the platform, lowercase letters, digits, `_` and `-`. `(account_id, platform, handle)` is unique. |
| `imported_at` | timestamptz | no | when its assets were last imported |

### program_assets

The program's structured scope as the API listed it at the last import: the assets in scope and the ones it lists as out of scope. A new import of the program replaces them in one transaction. Deleting a program's row deletes its assets.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `scope_id` | uuid | no | references `program_scopes` |
| `remote_id` | text | no | the structured scope's ID on the platform, which a submission names. `(scope_id, remote_id)` is the primary key. |
| `asset_type` | text | no | as the platform gives it, such as `SOURCE_CODE`, `URL` or `WILDCARD` |
| `identifier` | text | no | the asset, such as a repository URL |
| `eligible_for_submission` | boolean | no | true for an asset in scope, false for one the program lists as out of scope |
| `eligible_for_bounty` | boolean | no | |
| `max_severity` | text | yes | the highest severity the program accepts for it |
| `instruction` | text | yes | the program's note on the asset |

Migration `0009_program_scopes.sql` creates both tables.

### submissions

One row per report submitted to a program on the mock platform server. Sieve submits only to the mock server (requirement S4), and a report goes to each program once: `(report_id, scope_id)` is unique.

| Column | Type | Can be empty | Meaning |
|---|---|---|---|
| `id` | uuid | no | primary key |
| `report_id` | uuid | no | the exported report, references `reports` |
| `scope_id` | uuid | no | the program it went to, references `program_scopes` |
| `asset_remote_id` | text | no | the in-scope asset the report is on, by its ID on the platform, sent as `structured_scope_id` |
| `platform_url` | text | no | the mock server's address it went to |
| `remote_id` | text | no | the report's ID on the mock server |
| `submitted_by` | text | no | who submitted it |
| `submitted_at` | timestamptz | no | |

Migration `0010_submissions.sql` creates it.

### Times

`verdicts`, `finding_edits`, `reviews` and `report_texts` default `created_at` to `clock_timestamp()` instead of `now()`. `now()` is the start of the transaction, so two decisions on one finding in one transaction would get the same time, and "the latest" would be undefined.

We tested these tables on PostgreSQL 17.5 together with the scan side: the check constraints and keys reject every invalid row above, and the state rules and the export check in docs/finding-states.md give the expected result for every case there and for the three F5 acceptance tests.

## Indexes

Besides the primary keys and the unique constraints above:

| Table | Index | For |
|---|---|---|
| `findings` | `(scan_id)` | listing a scan's findings |
| `findings` | `(scan_id, file, start_line)` | findings in one file, and the deduplication rules that compare nearby lines |
| `findings` | `(group_id)` | the findings of a duplicate group |
| `findings` | `(fingerprint)` | finding earlier findings with the same fingerprint, for the hiding rules |
| `analyzer_runs` | `(scan_id)` | a scan's plug-in runs |
| `locations` | `(finding_id)` | a finding's locations and data-flow steps |
| `duplicate_groups` | `(scan_id)` | a scan's groups |
| `scans` | `(repo_url, created_at)` | the earlier scans of a repository |
| `scans` | `(account_id, created_at)` | an account's latest scans |
| `jobs` | `(created_at)` where `status = 'queued'` | the worker taking the oldest waiting job |
| `triage_runs` | `(scan_id, created_at)` | the runs of a scan, and whether its group step has finished |
| `llm_calls` | `(triage_run_id)` | the calls and the cost of a run (requirement N1) |
| `llm_calls` | `(cache_key, created_at DESC)` where `NOT cached AND error IS NULL AND stop_reason = 'complete'` | the cache lookup, created by `0002_llm_calls.sql` |
| `llm_calls` | `(job_id)` | the calls of a job, created by `0002_llm_calls.sql` |
| `verdicts` | `(finding_id, created_at DESC)` | the latest verdict of a finding |
| `verdicts` | `(group_id, created_at DESC)` | the latest verdict of a group |
| `verdict_llm_calls` | `(llm_call_id)` | the verdict a call belongs to, when reading the call log |
| `finding_edits` | `(finding_id, created_at DESC)` | the latest edit of a finding |
| `reviews` | `(finding_id, created_at DESC)` | the latest review of a finding, and its review history |
| `reports` | `(finding_id)` | the report of a finding |
| `reports` | `(group_id)` | the report of a group |
| `report_findings` | `(finding_id)` | whether a finding has been reported |
| `poc_checks` | `(guide_id, finished_at)` | the latest check of a PoC guide |
