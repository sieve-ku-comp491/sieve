# Architecture

Sieve runs on the researcher's machine as a Docker Compose deployment. This document has two views: the components and the interfaces between them, and the containers they run in. It refines Figure 2 of the project proposal.

## Component view

Dashed boxes and arrows are stretch goals.

```mermaid
flowchart TB
  subgraph clients [Clients]
    web["Review web app (React)"]
    cli[Command-line interface]
    harness[Evaluation harness]
  end

  api["REST API (FastAPI)"]

  subgraph services [Back end services]
    scan[Scan service]
    triage["Triage stage: grouping, false-positive check, severity"]
    report[Report service]
    platform[Platform module]
    poc[PoC check]
  end

  provider[Provider interface]
  db[("Findings store (PostgreSQL)")]
  analyzers["Analyzer containers: Semgrep, Bandit, SpotBugs, ESLint, Gitleaks"]
  target["Local copy of the target (Docker)"]
  mock[Mock submission server]

  subgraph outside [Outside services]
    llm[Hosted LLM APIs]
    h1[HackerOne API]
  end

  web -->|REST| api
  cli -->|REST| api
  harness -->|Python calls| services
  harness -->|SQL| db
  api -->|Python calls| services
  api -->|SQL| db
  services -->|SQL| db
  scan -->|"scan ends: triage job"| triage
  scan -->|plug-in contract| analyzers
  triage -->|provider interface| provider
  report -->|provider interface| provider
  provider -->|HTTPS| llm
  platform -.->|HTTPS| h1
  platform -.->|HTTP| mock
  poc -.->|Docker| target

  classDef stretch stroke-dasharray: 5 5
  class platform,poc,target,mock,h1 stretch
```

| Component | What it does | Interfaces | Task |
|---|---|---|---|
| Review web app | The scan page takes the link of a repository on GitHub, lists the repositories that may be scanned (`GET /scope`) and the analyzers (`GET /plugins`), and starts a scan of one repository with the ticked analyzers (`POST /scans`). The account page takes a person's own API keys. The analyzers page adds, turns off and removes plug-ins. The progress page follows the scan and its triage run (`GET /scans/{id}`). The review queue and the finding detail show each finding with the AI's verdict, reasoning, cited code and CVSS score. A person approves, rejects or edits each finding, and drafts, edits, approves and exports its report on the report preview. | REST | T5.1, T5.2 |
| Command-line interface | Starts a scan of a repository that is in scope, follows it until it ends, and lists its findings (`python -m app.cli`). | REST | T2.4 |
| Evaluation harness | Fetches the datasets, makes the neutral Benchmark copies and computes the metrics (`python -m app.eval`). Its runs store SARIF files with `python -m app.store load-sarif` and triage them with `python -m app.triage`, which call the back end's modules and the findings store directly, not through the REST API. | Python calls, SQL | T6.1 |
| REST API | One API for the web app and the CLI, listed in docs/interfaces.md, REST API. FastAPI generates its OpenAPI specification. It checks the scope before a scan is queued, works for the account that a request comes from, and refuses to export a report for a finding that is not approved. | REST, Python calls, SQL | T2.3 |
| Scan service | Checks the scope, which is the scope file and the repositories that the account added by their link, and the chosen analyzers, and queues the scan. In the worker, it exports the commit, runs one container per analyzer, converts each SARIF file to our finding format with that tool's adapter, and stores the findings. | plug-in contract, SQL | T2.1, T2.2 |
| Triage stage | One triage run per scan, in one budget: groups duplicates, checks each finding or group for false positives and scores its severity, and saves each verdict with its severity (#94). The worker queues the run when the scan ends. | triage API (docs/interfaces.md), provider interface, SQL | T3.2 to T3.4 |
| Report service | Drafts reports for approved findings in worker jobs, keeps every version of the text, and exports approved text as Markdown. | report schema (docs/interfaces.md), provider interface, SQL | T4.1 |
| Provider interface | The only way to reach an LLM. It renders prompt templates, answers repeated requests from the cache, tracks cost, enforces the run's budget and logs every call. | provider interface (docs/class-diagrams.md), HTTPS | T3.1 |
| Findings store | PostgreSQL tables for scans, analyzer runs, findings, locations, duplicate groups, triage runs, verdicts, finding edits, reviews, reports, LLM calls and the job queue. | SQL (docs/database.md) | T2.3 |
| Analyzer containers | One container per analyzer, with no network access except the build step of the Java plug-in. | plug-in contract | T2.1 |
| Platform module (stretch) | Imports a program's scope through the HackerOne Hacker API, and submits reports only to a mock server. | HTTPS, HTTP | T5.3, T5.4 |
| PoC check (stretch) | Writes a PoC guide for an approved finding's report, runs its PoC against a local Docker copy of the target on a network of its own, and marks the finding as verified or not (docs/poc.md). | provider interface, Docker, SQL | T4.3 |

The REST API and the services are modules of one Python back end (proposal, Table 2), so they call each other directly. Scans, triage runs and report drafts take minutes, so they run as background jobs in the worker, and the clients read their status. The deployment view shows where these jobs run.

A scan started from the web app goes through these steps, all inside Sieve:

1. The scan page reads `GET /scope` and `GET /plugins`. Both read the scope file, the account's own repositories, the plug-in manifests and the uploaded plug-ins again on every request, so they list what a scan request is checked against. A pasted link goes to `POST /scope` first, with the reason that the person may scan it, which adds its repository to the account's.
2. `POST /scans` takes the repository URL, an optional commit and the ticked analyzers in `plugins`, or `null` when every analyzer is ticked, so a full choice runs like a scan from the CLI. The scan service checks the URL against the scope and a partial choice against the plug-ins that are turned on, and only then records the scan and its `scan` job in one transaction. The answer is 202 with the scan's ID, and the page moves to the progress page.
3. The worker takes the job, checks the scope again, clones and exports the commit, and runs the chosen plug-ins that read the checkout's languages, at most two at a time.
4. When the scan ends as `completed` or `partial` with findings, the worker records its triage run and the run's `triage` job, with a budget of US$0.20 for each finding that isn't hidden. The triage job groups the scan, then checks and scores each item.
5. The progress page reads `GET /scans/{id}` every 2 seconds while the scan or its triage run is still going, and offers the review queue once the scan has findings. While the scan or its triage run is going, the queue reads the scan and its findings again every 5 seconds, so a verdict shows up there within 5 seconds of being saved.

The CLI starts a scan through the same `POST /scans`, without `plugins`. Without a choice, the scan runs every plug-in for the checkout's languages.

Besides the clone of the scanned repository, the Java build's requests to Maven Central and the download of a plug-in that the researcher adds, only two kinds of data leave the researcher's machine: requests to the hosted LLM APIs, which all go through the provider interface, and, as a stretch goal, requests to the HackerOne API. Analyzer containers have no network access. The evaluation harness also downloads its datasets and looks up CVEs in the NVD. The data flow diagram (docs/data-flow.md) lists exactly what each request contains.

## Deployment view

Sieve is one Docker Compose project with five services. The analyzer and build containers are not part of the project: the worker starts them for each plug-in run and removes them afterwards. Dashed boxes and arrows are stretch goals.

```mermaid
flowchart LR
  browser[Browser]
  cli[CLI]

  subgraph host [Researcher's machine]
    subgraph compose [Docker Compose project]
      web["web: React app on nginx"]
      api["backend: FastAPI back end"]
      db[("db: PostgreSQL 17")]
      worker["worker: runs background jobs"]
      proxy["maven-proxy: only CONNECT to repo.maven.apache.org:443"]
      mock[mock-platform]
    end
    docker[Host Docker Engine]
    data[("Volume sieve-data")]
    config[("Folders scope/ and plugins/")]
    subgraph perrun [Started by the worker for each plug-in run]
      build["Build container, Java only"]
      analyzer["Analyzer container, no network"]
    end
    target[Local copy of the target]
  end

  subgraph outside [Outside services]
    git[Git hosting]
    maven[Maven Central]
    llm[Hosted LLM APIs]
    h1[HackerOne API]
  end

  browser -->|HTTP, 127.0.0.1:8080| web
  web -->|REST with token| api
  cli -->|REST with token, 127.0.0.1:8000| api
  api -->|SQL| db
  worker -->|SQL| db
  api ---|read-only mount| data
  api ---|"read-only mount: scope/, plugins/"| config
  worker -->|Docker API, docker.sock| docker
  docker -->|starts| build
  docker -->|starts| analyzer
  worker ---|mount at /data| data
  worker ---|"read-only mount: scope/, plugins/"| config
  build -->|reads /src, writes /build| data
  analyzer -->|plug-in contract| data
  build -->|HTTPS via sieve-build| proxy
  proxy -->|HTTPS| maven
  worker -->|clone, HTTPS| git
  worker -->|provider interface, HTTPS| llm
  worker -.->|HTTPS| h1
  worker -.->|HTTP| mock
  docker -.->|starts| target

  classDef stretch stroke-dasharray: 5 5
  class mock,target,h1 stretch
```

The `db-data` volume, the Maven cache volumes and the `./exports` folder are left out of the diagram to keep it readable. The tables below list them. The Compose service of the back end is called `backend`. The rest of this document calls it the API.

The evaluation harness, `python -m app.store load-sarif` and `python -m app.triage` are not in the diagram either. `db` publishes no port and is only on the `backend` network, so they can't reach it from the host. Against the Compose database they run in the worker container, as `docker compose run --rm worker python -m ...`, as the README does for `load-sarif`. From a Python environment on the host, in `backend/` (docs/evaluation.md, Running it), they need a PostgreSQL of their own in `DATABASE_URL`, and LLM API keys of their own for the calls they make.

### Services

| Service | What runs in it | Ports | Networks | Volumes and secrets |
|---|---|---|---|---|
| `web` | the React app, built at image build time and served by nginx. nginx forwards `/api` to `backend` and adds the API token. It answers only requests whose `Host` is in `SIEVE_WEB_HOSTS`, which is `localhost` and `127.0.0.1` unless Compose sets it. | 8080, bound to 127.0.0.1 | `frontend` | the API token from `.env` |
| `backend` | the FastAPI back end: the REST API, the scope check, the list of plug-ins, the review workflow, report edits and approvals, and the Markdown export. It reads and writes the database, puts long tasks in the job queue, and reads checkouts to show cited code on the review screen. | 8000, bound to 127.0.0.1 | `frontend`, `backend` | `./exports` on the host, the `./scope` folder, the `./plugins` folder and `sieve-data` read-only, and from `.env` only `DATABASE_URL` and the API token |
| `worker` | the same image as `backend`, started with a different command. It takes jobs from the queue and runs scans, triage runs, report drafts, PoC guides and PoC checks, and builds and removes the images of uploaded plug-ins. | none | `backend`, `egress` | `sieve-data`, the Docker socket, the `./scope` and `./plugins` folders read-only, and the whole `.env`, with the LLM API keys |
| `maven-proxy` | Squid, a forward proxy that allows only tunnels to `repo.maven.apache.org`, Maven Central's host name, for the Java build step (docs/interfaces.md). Built from `maven-proxy/`. | none | `sieve-build`, `egress` | none |
| `db` | PostgreSQL 17 (`postgres:17`). | none | `backend` | `db-data` |
| `mock-platform` (stretch) | the mock platform server (T5.4, #133, docs/platform.md), from the back end's image with `python -m app.platform.mock_server`. It answers the report endpoints of the HackerOne Hacker API and keeps what it receives in memory. Started only with the `stretch` Compose profile, read-only and without capabilities. | none | `backend` | none |

Ports are bound to 127.0.0.1, so Sieve can't be reached from other machines on the network. The shared Sieve of the team is reached through a login (On AWS, below).

Secrets come from an `.env` file that Git ignores (requirement N4). For now the researcher makes it from `.env.example`, as the README says, with a random API token. The installation guide of T7.1 (#137) will cover it.

- Only `worker` gets the LLM API keys, because only the worker calls LLMs. It gets them with the rest of `.env`, which also holds the API token, but the worker never calls the API. With accounts, people connect their own keys in the web app, and the API encrypts each one for the worker as it arrives (docs/llm-provider.md, Keys of an account).
- The API requires the token on every request, and checks the `Host` header. Only nginx, the CLI and the worker's environment have the token. A container started by Sieve can't reach the API (docs/interfaces.md), and a web page that the researcher visits can't use it through DNS rebinding, because its requests carry another `Host`.

`backend` is on the `frontend` network, which has outside access, because Docker doesn't publish ports from an internal network. That the API makes no outside calls is a rule in its code, not something the network enforces.

On Linux, `backend` should run as the researcher's own user (`user: "${UID}:${GID}"`), and the installation guide should create `./exports` before the first start. Otherwise Docker creates the folder as root, and the researcher can't edit or delete the exported reports without `sudo`. The Compose file doesn't set `user:` yet, so on Linux `backend` runs as root and the exported files belong to root.

### Background jobs

Scans, triage runs and report drafts take minutes, so they run as jobs of the kinds `scan`, `triage` and `report_draft`. The kinds `plugin_add` and `plugin_remove` build and remove the image of an uploaded plug-in, because only the worker reaches Docker, GitHub and GitLab. The API only records a scan, draft or plug-in job and returns its ID, the worker records a scan's triage job when the scan ends, and the clients read the status. The queue is a `jobs` table in PostgreSQL, so we need no other queue service such as Redis.

- Sieve runs exactly one worker, which is enough for one researcher. It runs up to two analyzer containers at a time.
- The worker claims the oldest waiting job with `SELECT ... FOR UPDATE SKIP LOCKED`, sets it to running and commits, before it starts the work.
- It stores the findings of each plug-in run in one database transaction, so a crash never leaves half of a run's findings in the store.
- When a scan job ends with the scan `completed` or `partial`, the worker queues the scan's triage run and its job, with a budget of US$0.20 for each finding that isn't hidden and the models of `SIEVE_TRIAGE_MODELS`, `deepseek-flash,gpt-6-luna` by default. A scan with no findings gets no triage run, and `SIEVE_TRIAGE_MODELS=off` turns this off. With accounts, the models follow from the API keys that the scan's owner connected, and without a key there is no run (docs/llm-provider.md, Keys of an account). The run triages 32 items at a time, or the number in `SIEVE_TRIAGE_WORKERS`, at most 32. If the run can't be queued, the error is logged and the scan stays as it ended, so `POST /scans/{id}/triage` or `python -m app.triage` can still triage it.
- `docker stop` sends the worker SIGTERM, which it handles like Ctrl+C: the job in progress unwinds, so its own clean-up runs, such as the removal of a plug-in's or a PoC check's containers, and the worker exits. Without the handler, Python as the container's first process would ignore SIGTERM until Docker kills it.
- When the worker starts, it treats every job still marked as running as interrupted and marks it failed with the error `interrupted` (`recover_interrupted()` in `backend/app/store/jobs.py`). For a scan job, it marks the scan and its unfinished plug-in runs as failed with the reason `interrupted`, and removes every container, build and scan step alike, that is labeled with that scan. For a triage job, it marks the job's triage run as failed with the error `interrupted`, with the cost of the calls it made. An interrupted `report_draft` or `plugin_add` job is only marked failed, and the reviewer can ask for the draft, or add the plug-in, again. An interrupted `plugin_remove` job is queued again, because its plug-in is already gone from the lists and removing an image twice does no harm. An interrupted `poc_guide` or `poc_check` job is only marked failed too, and the worker removes every container and network that a PoC check left (`DockerSandbox.remove()` in `backend/app/poc/sandbox.py`).

### Networks

| Network | Members | Outside access | Why |
|---|---|---|---|
| `frontend` | `web`, `backend` | yes, Docker's default | the browser reaches `web`, and `web` forwards to `backend` |
| `backend` | `backend`, `worker`, `db`, `mock-platform` | no (`internal: true`) | the database can't be reached from outside the project and can't reach out |
| `egress` | `worker`, `maven-proxy` | yes | clones of public repositories, plug-ins from GitHub and GitLab, calls to the LLM APIs, and Maven downloads through the proxy |
| `sieve-build` | `maven-proxy`, and one build container at a time | no (`internal: true`, and no host address on the bridge) | the build container can reach only the proxy. `test_runner_docker.py` checks that it reaches neither the internet nor the host through a gateway address, on Docker Desktop and on Linux in CI. |
| none | every analyzer container | no | `--network none` (docs/interfaces.md) |
| `sieve-poc-<check>` | the target and the PoC container of one PoC check | no (`internal: true`, and no host address on the bridge) | the PoC reaches only the local copy of the target. The worker creates it for each check, checks that it is internal and holds only the target, and removes it afterwards (docs/poc.md). |

`sieve-build` gets the fixed name `sieve-build` with Compose's `name:` key, so the worker can attach build containers to it.

### Volumes

| Volume | Mounted in | Contents |
|---|---|---|
| `db-data` | `db` | the database files |
| `sieve-data` | `worker` at /data, `backend` read-only, and parts of it in analyzer and build containers | `scans/<scan ID>/src` for the files of the scanned commit, exported without the .git folder, `runs/<run ID>/out` for the SARIF file, `runs/<run ID>/build` for the Java build, and `runs/<run ID>/log` |
| `m2-<repository key>` | build containers at /cache/m2 | Maven's local repository, one volume per scanned repository (docs/interfaces.md). Docker creates each one the first time a build mounts it. |
| `./scope` | `backend` and `worker` at /etc/sieve, read-only | `scope.toml`, the repositories Sieve may scan (requirement F2), edited by the researcher. The folder is mounted, not the file, so an edit saved as a new file is seen. |
| `./plugins` | `backend` and `worker` at /plugins, read-only | the manifests of the plug-ins that come with Sieve. The worker runs the plug-ins they name, and `backend` lists them for `GET /plugins` and checks a scan's chosen plug-ins against them. The uploaded plug-ins are in the database. |
| `./exports` | `backend` at /exports | exported reports, as a folder on the host so the researcher can open them |

`sieve-data` gets the fixed name `sieve-data` with Compose's `name:` key, so the worker can refer to it when it starts containers.

### How the worker starts analyzer containers

The worker talks to the host's Docker Engine through the Docker socket, mounted into the worker container. It uses the Docker SDK for Python, version 7.2.0 or later, so starting an analyzer is plain Python code with no shell commands. The analyzer container is a sibling of the worker, not a container inside it.

The socket's path is a setting, `DOCKER_SOCKET`, with the default `/var/run/docker.sock`. That default works on Docker Engine for Linux and on Docker Desktop, which we tested on Windows.

The worker builds the image of an uploaded plug-in with the `docker build` command instead of the SDK. The SDK can only use Docker's old builder, which refuses `COPY --chmod` and `ADD --checksum`, and the Dockerfiles of our own plug-ins use them. The back end's image has the `docker` command and buildx, from Docker's `docker:29.8.1-cli` image.

Because the host's Docker Engine starts the container, a path inside the worker means nothing to it. The worker therefore mounts parts of the named volume with the `volume-subpath` option, which needs Docker Engine 26 or later and the SDK's `Mount(subpath=...)`, added in Docker SDK 7.2.0:

    --mount type=volume,src=sieve-data,dst=/src,volume-subpath=scans/42/src,readonly
    --mount type=volume,src=sieve-data,dst=/out,volume-subpath=runs/7/out

A subpath must exist before the container starts, or the start fails. So the worker creates `runs/<run ID>/out` and, for the Java plug-in, `runs/<run ID>/build` before each run, and gives them to user 10001, which the plug-in runs as. If a container is created but fails to start, the runner removes it itself and ends the run with the reason `runner_error`.

We considered three other ways:

| Option | Why we didn't choose it |
|---|---|
| Docker-in-Docker | needs a privileged container, which is root on the host as well, and a second Docker Engine to keep images in |
| A proxy in front of the socket that allows only some API calls | creating containers must stay allowed, and a created container can mount any host path, so the proxy limits little and adds a service |
| Rootless Docker or Podman on the host | the strongest option, but it is set up differently on Windows, macOS and Linux, and we want one installation guide. Because the socket path is a setting, a researcher on Linux could try it, but we haven't tested it, and Podman's support for volume subpaths is unknown. |

The trade-off: access to the Docker socket is the same as root access on the host. If the worker were taken over, the attacker could start a container that mounts the host's file system. We accept this risk because:

- Only the worker has the socket. The API, which the browser and CLI talk to, doesn't.
- The worker has no ports, so nothing can connect to it.
- The worker never runs code from the scanned repository. It does read the checkout: the adapters read the flagged lines, and the triage agent reads code for its prompts. The export contains no symbolic links (docs/interfaces.md), and every read goes through one checkout reader that refuses any path that leaves the checkout.
- Cloning can't run code from the repository either. Git doesn't run hooks from a cloned repository, the worker clones without submodules, and the worker image pins a Git release that fixes the known clone-time attacks through submodules (CVE-2024-32002, CVE-2025-48384): 2.50.1 or later, or a maintenance release with the same fixes. The image has Debian 13's Git 2.47.3, released together with 2.50.1, because Debian 13 has no newer Git package.
- The worker starts only images named in plug-in manifests, with the flags fixed in the runner's code, and for a PoC check the images of `backend/app/poc/targets.toml` and the PoC image fixed in `app/poc/sandbox.py`. A PoC is data, a list of HTTP requests to paths on the target, never code that the worker runs. Requests from the API pass only IDs, never image names, paths or flags. A scan that chooses its analyzers stores their plug-in names, which the API checks against the manifests, and the worker runs only plug-ins whose names are on that list, from its own manifests and from those of uploads that passed the checks.
- An uploaded plug-in is built by Docker, not in the worker, and Docker knows its image only as `sieve-upload-<ID of the upload>`, so it can't take the place of another image, nor of the same plug-in in someone else's account. Its Dockerfile runs with internet access and can be harmful, which docs/interfaces.md explains under Adding and removing a plug-in. Adding one takes the API token, and `SIEVE_PLUGIN_UPLOADS=off` refuses it.
- Sieve runs on the researcher's own machine, listens only on 127.0.0.1, and its API requires a token. The team's Sieve on AWS is reached only through CloudFront and a login (Deployment view, On AWS).

### On AWS

The team also shares one Sieve on AWS (docs/deployment.md). It is the same Compose project on one EC2 instance, with `deploy/docker-compose.aws.yml` added to `docker-compose.yml`. That file adds the services `login` and `migrate` and changes a few settings of the others. `deploy/aws.yaml` creates everything around the instance.

```mermaid
flowchart LR
  person[Team member's browser]

  subgraph aws [AWS, eu-central-1]
    cloudfront[CloudFront]
    cognito[Cognito user pool]
    store[Parameter Store]
    subgraph instance [EC2 instance]
      start["start.py, run by systemd"]
      subgraph compose [Docker Compose project]
        login["login: OAuth2 Proxy"]
        web["web: nginx, adds the API token"]
        rest["backend, worker, db and maven-proxy, as above"]
      end
    end
  end

  person -->|HTTPS| cloudfront
  person -->|password, HTTPS| cognito
  cloudfront -->|HTTP inside the VPC, port 4180| login
  login -->|checks the login, HTTPS| cognito
  login -->|the landing page, or with a login everything| web
  web -->|REST with token| rest
  start -->|reads settings and secrets, HTTPS| store
  start -->|docker compose up| compose
```

Who can reach what:

- The instance's security group lets in one port, that of `login`, and only from the group that AWS keeps for our own CloudFront distribution. There is no SSH: a shell on the instance goes through AWS Session Manager, which needs our AWS account and no open port.
- Someone without a login gets the landing page at `/` (`frontend/landing.html`) with its fonts and styles, and nothing else: for any other page, `login` sends them to the Cognito page, and it answers their API requests with 401. With a login, `/` is the app. nginx adds the API token to every request that reaches it, so `login` is what keeps other people out. Nobody can sign up, because only we can add people to the user pool. A login lasts 12 hours.
- `login` names the person in two headers of each request, `X-Forwarded-User` and `X-Forwarded-Email`, in place of whatever the browser sent. The API works for the account of that person, answers 401 when a request names nobody, and reaches the database only with a connection that sees nothing of the other accounts (docs/database.md, Accounts).
- The service `migrate` creates and updates the tables as their owner and ends before `backend` and `worker` start. Those two log in to the database as a role that owns nothing. `backend` has no way to the owner. The worker isn't given the owner's password, but it could still get at the owner through the Docker socket, as at everything else on the instance.
- `web` and `backend` publish no port there, so every request comes through `login`. Requests that change data are accepted only from the CloudFront address (`SIEVE_UI_ORIGINS`).
- The analyzer and PoC containers are started as on a laptop, so they have no network there either. No container on a Docker network can get the AWS credentials of the instance, because AWS sends the token for them only one network hop far (`HttpPutResponseHopLimit: 1`). The worker could still take over the instance through the Docker socket, as it could a laptop. Of the parameters in our AWS account, the instance can read only those of Sieve, under `/sieve/`.

The two passwords of the database, the API token, the secret that opens people's API keys and the key of the login's cookie are encrypted in Parameter Store. `deploy/start.py` reads them on every boot and passes them to Docker Compose in its environment, so they are in no image and in no file of the checkout. Docker keeps the environment of each container in its own files, which only root can read, on the instance's encrypted disk.
