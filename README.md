# Sieve

Sieve is a pluggable framework for white-box security testing. Static analyzers plug in through SARIF, an AI agent removes duplicate findings, checks for false positives and scores severity, and a person approves each finding before Sieve writes a report. It is our COMP 491 project at Koç University. The project website is at https://sieve-ku-comp491.github.io.

The design documents are in docs/. How we write commits, issues and pull requests is in CONTRIBUTING.md.

## Install and use Sieve

docs/installation.md goes from a machine with only Docker and Git to a first scan of PyGoat. To add an analyzer, see plugins/README.md.

## Setup

This section is for working on Sieve itself. You need Python 3.14, Docker with Docker Compose, and git.

### Install Python 3.14

On macOS with Homebrew:

    brew install python@3.14

Check it with `python3.14 --version`. On other systems, download Python 3.14 from python.org.

### Create a virtual environment and install the dependencies

Run this in the repo root:

    python3.14 -m venv .venv
    source .venv/bin/activate
    pip install -r backend/requirements-dev.txt

`requirements.txt` has the packages the back end runs on, and `requirements-dev.txt` adds the test and lint tools. Every package is pinned to an exact version, so all of our machines, CI and the Docker image use the same ones. If you add a package, pin its exact version in the same pull request.

### Run the tests

    cd backend
    pytest
    ruff check .

### Start the environment

Copy the example environment file and fill in the values:

    cp .env.example .env

`POSTGRES_USER`, `POSTGRES_PASSWORD` and `POSTGRES_DB` can be anything you like for local development. Set `DATABASE_URL` to match them, for example `postgresql://sieve:secret@db:5432/sieve` when the user is `sieve`, the password is `secret` and the database is `sieve`. Set `SIEVE_API_TOKEN` to a random value, which every request to the API must carry, for example the output of:

    python3 -c "import secrets; print(secrets.token_urlsafe(32))"

After each scan that ends as completed or partial, the worker queues a triage run of it that may spend up to US$0.20 per finding. Leave `SIEVE_TRIAGE_MODELS` empty for the two models the pilot chose, `deepseek-flash` and then `gpt-6-luna`, which need `DEEPSEEK_API_KEY` and `OPENAI_API_KEY`. Set it to one model, or two separated by a comma, to use others, or to `off` to triage only with `python -m app.triage`. `SIEVE_TRIAGE_WORKERS` sets how many items a triage run triages at a time, 32 by default and at most 32.

More analyzers can be added from the web app while Sieve runs, from GitHub, GitLab or a zip file (plugins/README.md). Set `SIEVE_PLUGIN_UPLOADS` to `off` to refuse that, for example when others can reach your Sieve.

`HACKERONE_API_USERNAME` and `HACKERONE_API_TOKEN` are only for the stretch goal of importing a bug bounty program's scope from HackerOne, and can stay empty otherwise (docs/platform.md).

Never commit `.env`.

Build the images of the plug-ins, and get the ones of the PoC sandbox, once:

    python3 scripts/build_images.py

Then start the back end, the worker and PostgreSQL with one command:

    docker compose up --build

The back end is at http://localhost:8000. Before it starts, it creates or updates the database tables. Check that it is running, with the token from `.env`:

    curl -H "Authorization: Bearer <your SIEVE_API_TOKEN>" http://localhost:8000/health

It should answer `{"status":"ok"}`. Without the token, or with a `Host` other than `localhost` or `127.0.0.1`, the API refuses the request (docs/architecture.md). The web app at http://localhost:8080 adds the token itself. The API specification is in docs/openapi.json. The database lives in a Docker volume named `db-data`, so it survives restarts. To stop everything, press Ctrl+C, or run `docker compose down` from another terminal. To delete the database too, run `docker compose down -v`. docs/deployment.md says how the team runs Sieve on AWS.

Reports exported through the API are written to `./exports` in the repo root, which Git ignores.

### Scope file

`scope/scope.toml` lists the repositories Sieve may scan (requirement F2). A public repository on GitHub can also be added by its link on the scan page. The API refuses a scan of any other repository before it clones anything or starts any container, and the worker clones the URL that is listed, not the one in the request.

The scope file is for public code only. Sieve sends code from these repositories to hosted LLM APIs, so never list confidential code, such as a client's private repository (requirement N4). Sieve clones without credentials, so a private repository fails even when it is listed.

Each entry has the repository's URL and the reason we may scan it: it is our own code, a deliberately vulnerable application, source code that a bug bounty program lists in its scope, or public code at a commit with a published CVE, scanned for our evaluation:

    [[repository]]
    url = "https://github.com/adeyosemanputra/pygoat"
    reason = "OWASP PyGoat, a deliberately vulnerable application"

Rules:

- A URL starts with `https://` and has no user name or password, port, query or fragment. URLs are compared with the host in lowercase and without a trailing `/` or `.git`, so `https://GitHub.com/adeyosemanputra/pygoat.git` matches the entry above. An entry allows exactly one repository, not the owner's other repositories.
- The commit must be on a branch or tag of the listed repository. GitHub serves a commit pushed to any fork through the original repository's URL, so a commit outside its branches and tags is refused.
- An entry without a `reason`, or with a URL that breaks these rules, stops the file from loading, and every scan is refused until it is fixed.

The API and the worker read the file on every scan, so an edit takes effect without a restart. Compose mounts the `scope` folder read-only at `/etc/sieve`, rather than the file itself: many editors save a file by writing a new one and renaming it, and a container with the file mounted would go on reading the old one.

### Scan a repository from the command line

The command-line interface calls the API with the token. It needs only Python 3.14, no packages. From `backend/`, with the environment started:

    python -m app.cli scan https://github.com/adeyosemanputra/pygoat --commit 2aa4cc1

`--commit` takes a commit hash, a branch or a tag, and the default branch is used without it. The command prints each step until the scan ends: the commit and the languages found, and each plug-in's status. The worker runs Semgrep, Bandit, ESLint and Gitleaks as the languages need. Then list the findings with the scan ID it printed:

    python -m app.cli findings <scan ID>

`--tool semgrep` keeps one plug-in's findings, and `--json` prints them as JSON. The CLI reads `SIEVE_API_TOKEN` from the environment, or from the `.env` file in the current folder or a folder above it, and reaches the API at `SIEVE_API_URL`, `http://127.0.0.1:8000` by default. `python -m app.cli scan https://github.com/OWASP/NodeGoat` shows the refusal for a repository that is not in the scope file. Scans can also be started with `POST /scans` (docs/openapi.json).

Each scan's checkout and each plug-in run's SARIF file and log stay in the `sieve-data` volume (docs/architecture.md). The worker is the only service with the Docker socket.

### Load a saved Semgrep run of PyGoat

Besides a scan, findings can get into the store from a SARIF file that the Semgrep plug-in wrote earlier. You need the SARIF file (`results.sarif`, and `scan-info.json` if you have it) and the PyGoat files it scanned, at commit `2aa4cc14f251e4a780e94e200aed6b36a5b15c21`. Put them in one folder, for example `~/sieve-import`:

    git clone https://github.com/adeyosemanputra/pygoat ~/pygoat
    mkdir -p ~/sieve-import/src
    git -C ~/pygoat archive 2aa4cc14f251e4a780e94e200aed6b36a5b15c21 | tar -x -C ~/sieve-import/src
    cp results.sarif scan-info.json ~/sieve-import/

Then, with the environment started, run from the repo root:

    docker compose run --rm \
      -v "$HOME/sieve-import:/import:ro" \
      worker python -m app.store load-sarif \
      --manifest /plugins/semgrep/plugin.toml \
      --sarif /import/results.sarif --checkout /import/src \
      --repo-url https://github.com/adeyosemanputra/pygoat \
      --commit 2aa4cc14f251e4a780e94e200aed6b36a5b15c21

It prints the new scan's ID and the number of findings, 153 for the run in docs/ui-mockups.md. The scan then shows up in `GET /scans`, and its findings in `GET /scans/<scan ID>/findings`. Each load is a new scan. To store several plug-ins' runs on the same checkout as one scan, so that deduplication can group their findings, give `--manifest` and `--sarif` once per run.

`load-sarif` checks `--repo-url` against the scope file, as `POST /scans` does, and stores it normalized. Outside Compose, from `backend/`, point `SIEVE_SCOPE_FILE` at `../scope/scope.toml`. The one exception is an evaluation run of a neutral Benchmark copy (docs/evaluation.md), which is stored under `eval:benchmark-java/<run>` or `eval:benchmark-python/<run>` without a scope entry. `<run>` is a label of the run's own, such as `t6.4`, in lowercase letters, digits, `.`, `_` and `-`, so the matching of repeated scans doesn't carry reviews from one run to the next. The CLI, `POST /scans` and the worker refuse `eval:` URLs.
