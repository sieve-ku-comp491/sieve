# PoC guides and the sandbox check

A stretch goal (T4.3, deliverable D4.3, requirement S1): an approved finding's report gets a PoC guide, the steps to reproduce it, and a check runs the PoC against a local Docker copy of the target and marks the finding as verified or not. PoC code runs only against local copies, never against a live system (docs/requirements.md, Out of scope).

The code is in `backend/app/poc/`, the tables in docs/database.md (`poc_guides`, `poc_checks` and the view `poc_status`), and the endpoints in docs/interfaces.md, "Review screen API".

## The guide

A guide belongs to a report and has two parts:

- `steps`: what a person does to reproduce the finding on a local copy of the target, one string per step.
- `poc`: the same steps as HTTP requests that the sandbox sends, and a success condition.

The PoC is data, not code:

```json
{
  "requests": [
    {"method": "POST", "path": "/lab", "form": {"username": "' UNION SELECT '{{nonce}}', 'x' --", "password": "x"}}
  ],
  "success": {"status": 200, "body_contains": "<pre>{{nonce}}</pre>"}
}
```

| Key | Meaning |
|---|---|
| `requests` | 1 to 20 requests, sent in order with one cookie jar, so a login or a registration carries over to the next request |
| `method`, `path` | GET, POST, PUT, PATCH or DELETE, and a path on the target that starts with `/`. A full URL, `//host`, a backslash or a control character is refused. |
| `form`, `json`, `body` | at most one body: form fields, a JSON value or a string |
| `headers` | strings, but not `Host` or `Content-Length` |
| `extract` | variable names, each with a regular expression of one group that is matched against the answer's body, such as a CSRF token |
| `success` | `body_contains`, a text that the answer to the last request has to contain, and optionally its `status` |

`{{name}}` in any string is replaced by an extracted value, and `{{nonce}}` by 16 random hex digits that are new for every run. A PoC that makes the application repeat a value, such as a UNION SELECT or a reflected script, puts the nonce into both the request and `body_contains`, so the marker proves that the input reached the vulnerable code. The marker has to be something that a normal answer, a failed attempt or an error page that repeats the input can't contain: PyGoat's lab prints the failed query under the error, so its marker is the nonce inside the `<pre>` of "Logged in as", not the nonce alone.

The model drafts a guide with the template `app/llm/prompts/poc_guide.md`, from the report's title, summary and steps and from the finding's rules, CWEs, verdict and code, which the report store reads and masks as for a report draft, so a secret Gitleaks found stays hidden. The local copy's name and address go with it. An answer that isn't a guide the sandbox can run is asked for once more, with what was wrong, and nothing is saved when the second answer fails too. A reviewer can also write a guide by hand, through `PATCH /reports/{id}/poc`.

Every draft and edit is a new version, like a report's text. A person approves a version before its PoC runs in the sandbox and before it goes into the exported report. Every export format puts an approved guide under "Proof of concept", after the steps to reproduce: its steps, how its latest check ended, and the PoC in a code block. In the HackerOne and Bugcrowd files it is a subsection of the steps to reproduce, so it goes into the form's description field with them. A guide that is not approved is left out.

## The local copies

`backend/app/poc/targets.toml` lists the local copy of each target app, at the commit Sieve scans (`backend/app/eval/sources.toml`):

| Target | Image | Runs the code in | Port |
|---|---|---|---|
| `juice-shop` | `bkimminich/juice-shop:v20.3.0@sha256:cea5a4af...3bf27` | the whole repository | 3000 |
| `webgoat` | `webgoat/webgoat:v2026.5@sha256:95c23e70...be86a` | the whole repository | 8080 |
| `pygoat-sql-injection-lab` | `sieve-poc-pygoat-sqli:2aa4cc1`, built from `dockerized_labs/sql_injection_lab` at PyGoat's pinned commit | `dockerized_labs/sql_injection_lab/` | 5012 |

PyGoat's labs run as separate apps, each from its own folder, and its main Django app no longer holds the SQL injection lab, so the target is the lab's own image. It has no image on a registry, so `targets.toml` gives the command that builds it from the pinned commit, and each check records the image ID it ran. Its Dockerfile starts from `python:3.9-alpine` without a digest, so a later build can have another ID. A registry image must be pinned by digest. The lab's image has no `USER` line, so it would run as root, and a PoC of a command injection would get a root shell in it: its entry sets `user = "65534:65534"`, `read_only = true` and `tmpfs = ["/tmp"]`. The lab only reads its `database.db`, and it works that way. Juice Shop and WebGoat already run as users of their own and write to their data folders, so they keep the defaults.

A report's PoC runs only against the target of the repository and commit of its scan whose paths hold every location of the report. A scan of another commit, a repository with no entry and a file outside every target's paths are refused, and the API says why. The check doesn't pull or build images: a missing one ends the check with an error that names the `docker pull` or `docker build` command.

## The sandbox

The worker runs a check as a `poc_check` job, since only the worker has the Docker socket (docs/architecture.md). For each check it:

1. Creates a Docker network of its own, `sieve-poc-<check>`, with `internal: true` and `com.docker.network.bridge.inhibit_ipv4`, so it has no route out and no address of the host on its bridge, and checks both, as for `sieve-build`.
2. Starts the target from its image on that network under the alias `target`, with no published port, all capabilities dropped, `no-new-privileges`, 2 GB of memory, 2 CPUs and 1024 processes, and the user, read-only root file system and in-memory folders of its entry in `targets.toml`, if it sets them.
3. Checks that the network holds the target and nothing else.
4. Runs the PoC container: `app/poc/sandbox_runner.py`, passed to `python -I -c` in `python:3.14-alpine@sha256:5862d971...bab67`, with the flags of an analyzer container from `app.runner.docker_engine.create_arguments`: read-only, `/tmp` in memory, user 65534, all capabilities dropped, `no-new-privileges`, 256 MB, 1 CPU and 64 processes. It gets only the PoC, the target's address, the ready path and the nonce, no mount and no key. It waits until the target answers, sends the requests and checks the success condition. It refuses a redirect to another host and uses no proxy.
5. Records the result, the image IDs, the times and the log, the PoC container's output followed by the last 100 lines of the target's, in `poc_checks`, and removes both containers and the network, whatever happened. `docker stop` sends the worker SIGTERM, which it treats like Ctrl+C, so a check in progress unwinds and removes them too. A worker that was killed without that removes what the check left when it starts again.

The result is `verified` when the last answer met the success condition, `not_verified` when it didn't, and `error` when the PoC couldn't run to its end, such as a missing image or a target that didn't answer in time. An answer's body goes into the log as one JSON string, so a target can't print a line that passes for the result. `tests/test_poc_docker.py` runs a small stand-in target in CI that tries to reach 1.1.1.1, `host.docker.internal` and example.com before it serves, and checks that all three are unreachable and that nothing is left behind.

A finding's `poc_status` is the latest check of the latest guide of its report. A new version of the guide is "not checked" until its own check. The review queue shows a PoC mark next to a finding whose report has a check, the finding detail says whether an approved finding's PoC was verified, not verified or not checked, and the report preview has a Proof of concept panel under the export check that writes, approves and runs the guide and shows its log.

## From the command line

`python -m app.poc run <file>` runs the PoC of a JSON file with `target` and `poc` in the sandbox, without a database, and prints the log and the result. `--out` also writes them as JSON. The PoCs below are in `backend/app/poc/examples/`. From `backend/`, with the images pulled and PyGoat's lab built:

    docker pull bkimminich/juice-shop:v20.3.0@sha256:cea5a4af4aacee498c491491af0408934ec81d004035c0a02ef3e54395e3bf27
    docker pull webgoat/webgoat:v2026.5@sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a
    docker build -t sieve-poc-pygoat-sqli:2aa4cc1 https://github.com/adeyosemanputra/pygoat.git#2aa4cc14f251e4a780e94e200aed6b36a5b15c21:dockerized_labs/sql_injection_lab
    python -m app.poc run app/poc/examples/juice-shop.json

## The runs for S1

S1's acceptance test is a PoC that runs in the sandbox for at least one confirmed finding in each of PyGoat, WebGoat and Juice Shop. We wrote one PoC by hand for a SQL injection finding of each app's evaluation scan, ran each with `python -m app.poc run` and then through the store: the finding stored with a verdict and an approval set by hand, a report drafted, the guide saved, approved and checked by the PoC service with the Docker sandbox, on 2 Dec 2026 with Docker Desktop on Windows 11. Both runs of each PoC ended `verified`, and `poc_status` gave `verified` for each finding. WebGoat's first try, before these, ended `not_verified`: its registration takes a password of at most 10 characters, so no user was made and the lesson answered with the login page. The PoC now uses a shorter one. The PoC image was `python:3.14-alpine`, ID `sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67`, in every run. On 3 Dec 2026 we ran PyGoat's PoC again with `python -m app.poc run`, after its target started running as user 65534 on a read-only file system, and it was verified again, against a new build of the lab with the ID `sha256:8d525af16c5d5fd9974fb7b9d1504cf5a7ed41a965fbd5cec1e118d3ee3ae884`.

| App | Finding | PoC | Success condition | Target image ID | Result |
|---|---|---|---|---|---|
| Juice Shop | `45229e86`, Semgrep `sequelize-raw-query`, CWE-89, `routes/login.ts` line 34, labeled a true positive in `juice-shop-labels.csv` | `POST /rest/user/login` with the email `' OR 1=1--` | status 200 and `"umail":"admin@juice-sh.op"`: a login token for the first user, the admin, with no valid password | `sha256:cea5a4af4aacee498c491491af0408934ec81d004035c0a02ef3e54395e3bf27` | verified, target ready after 4 s in the run through the store |
| WebGoat | `47e9e46c`, Semgrep `formatted-sql-string`, CWE-89, `SqlInjectionLesson5a.java` line 52 | register a user, then `POST /WebGoat/SqlInjection/assignment5a` with `Smith'`, `or` and `'1'='1` | status 200 and `333498703333`, a card number of Jane Plane that only the whole `user_data` table holds | `sha256:95c23e70502d0e0e11a826a73889e2ca93f965171202c17c0c59353ba67be86a` | verified, target ready after 12 s |
| PyGoat | `f6de28c0`, Semgrep `sql-injection-db-cursor-execute`, CWE-89, `dockerized_labs/sql_injection_lab/app.py` lines 46 to 69 | `POST /lab` with the user name `' UNION SELECT '{{nonce}}', 'x' --` | status 200 and `<pre>{{nonce}}</pre>`, the nonce shown as the logged-in user | `sha256:a9455f56fb3b5dc4baead6b29271e9c2c5b03e3b36a1cc65ab53739fae558bbf` | verified, target ready at once |

Juice Shop's own log in the check confirms the attack ("Solved 2-star loginAdminChallenge"), and it also reports that it can't reach its outside services, such as `https://www.alchemy.com/`, which the sandbox network blocks.

For Juice Shop we also asked deepseek-flash for a guide once, through the PoC service with the real provider, for US$0.004 together with the report's draft. Its PoC was valid on the first answer and ended `verified`: the same login request with `' OR 1=1 -- `, but with the weaker marker `"authentication"` and status 200, which any successful login has. The success condition only rules out a failed login, which answers 401, so a reviewer should make such a marker specific before approving, as the hand-written PoC does. The PoCs of the other two apps were written by hand only, so how well the model writes PoCs that need a session, as WebGoat's does, is not measured.

## Limits

- A PoC is a sequence of HTTP requests. A finding that needs a browser to show, such as a DOM XSS, or another protocol, can't be checked yet.
- Each check creates a Docker network, which takes an address range from Docker's default pools. A Docker Engine with every pool in use refuses it, and the check ends with an error that says so.
- Each check starts a fresh copy of the target, which takes from a second (PyGoat's lab) to about 15 seconds (WebGoat), and up to the target's `ready_seconds` before it gives up.
- The success condition is a text in the last answer. A marker that a normal answer can contain gives a `verified` that proves nothing, so the guide's approval is where a person checks it.
