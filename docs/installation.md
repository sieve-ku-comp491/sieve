# Installation guide

This guide goes from a machine with only Docker and Git to a first scan of PyGoat on the review screen (T7.1, #137, requirement N6, test 1). To work on Sieve's own code, see Setup in [README.md](../README.md) as well.

## What you need

- Docker Engine 26 or later with Docker Compose. Docker Desktop has both.
- Git.
- An internet connection: to build the images, to clone the scanned repository, and for the LLM API calls.
- For the AI triage, an API key from DeepSeek and one from OpenAI, each with credit. Sieve also works without them, but then the findings get no verdict (Step 2).

On Windows, run the commands of this guide in Git Bash, which comes with Git for Windows.

Check Docker first. Both commands must answer, and the first must print 26 or higher:

    docker version --format '{{.Server.Version}}'
    docker compose version

Sieve gives its worker the Docker socket, which is the same as root access on the machine (docs/architecture.md, "How the worker starts analyzer containers"). Install it on your own machine, not on a shared server.

## Step 1: Get Sieve

    git clone https://github.com/sieve-ku-comp491/sieve.git
    cd sieve
    mkdir -p exports

Every command below runs in this folder. `exports` is where Sieve writes the reports you export. If it doesn't exist, Docker creates it, and on Linux it then belongs to root.

## Step 2: Make the settings file

Sieve reads its settings from a file called `.env`. These commands make it from the example, with a random database password and a random API token:

    cp .env.example .env
    password=$(openssl rand -hex 16)
    token=$(openssl rand -hex 32)
    sed -i.bak \
      -e "s|^POSTGRES_USER=.*|POSTGRES_USER=sieve|" \
      -e "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$password|" \
      -e "s|^POSTGRES_DB=.*|POSTGRES_DB=sieve|" \
      -e "s|^DATABASE_URL=.*|DATABASE_URL=postgresql://sieve:$password@db:5432/sieve|" \
      -e "s|^SIEVE_API_TOKEN=.*|SIEVE_API_TOKEN=$token|" .env
    rm .env.bak

Then open `.env` in an editor and choose one of these:

| You have | Set in `.env` |
|---|---|
| both keys | `DEEPSEEK_API_KEY` and `OPENAI_API_KEY`. `deepseek-flash` checks every finding, and `gpt-6-luna` decides the ones it is unsure of. |
| only a DeepSeek key | `DEEPSEEK_API_KEY`, and `SIEVE_TRIAGE_MODELS=deepseek-flash` |
| only an OpenAI key | `OPENAI_API_KEY`, and `SIEVE_TRIAGE_MODELS=gpt-6-luna` |
| no key | `SIEVE_TRIAGE_MODELS=off`. You see the analyzers' findings, but they get no verdict, so they can't be approved or reported. |

Check the file. This prints nothing when it is complete, and names the variable when one is missing:

    docker compose config -q

`.env` holds your keys. Git ignores it. Never commit it or send it to anyone.

The other settings can stay empty:

| Setting | What it is for |
|---|---|
| `SIEVE_PLUGIN_UPLOADS` | `off` refuses new analyzers from the web app (plugins/README.md). Set it when others can reach your Sieve. |
| `SIEVE_TRIAGE_WORKERS` | how many findings are triaged at a time, 32 when it is empty, and at most 32 |
| `ANTHROPIC_API_KEY`, `DASHSCOPE_API_KEY`, `DASHSCOPE_BASE_URL`, `ZAI_API_KEY`, `MOONSHOT_API_KEY` | other model providers (docs/llm-provider.md) |
| `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN` | importing a bug bounty program's scope (docs/platform.md) |

## Step 3: Build the analyzer images

Sieve runs each analyzer in a container of its own and never downloads one by itself, so build the images once. PyGoat has Python and JavaScript files and needs these four:

    docker build -t sieve-plugin-semgrep:1.183.0-16b9e6d plugins/semgrep
    docker build -t sieve-plugin-bandit:1.9.4 plugins/bandit
    docker build -t sieve-plugin-eslint:10.14.0-security4.2.1 plugins/eslint
    docker build -t sieve-plugin-gitleaks:8.30.1 plugins/gitleaks

To scan Java code such as WebGoat too, also build SpotBugs, which has two images:

    docker build --target build -t sieve-plugin-spotbugs-build:jdk25-3.9.16 plugins/spotbugs
    docker build --target scan -t sieve-plugin-spotbugs:4.10.5-fsb1.14.0 plugins/spotbugs

With Python 3.11 or later on the machine, `python3 scripts/build_images.py` does all of this in one step, and also gets the images of the PoC check (docs/poc.md).

`docker images "sieve-plugin-*"` lists what you built. The tags must be exactly these, because each `plugin.toml` names its image.

## Step 4: Start Sieve

    docker compose up --build -d

The first start builds Sieve's own images and creates the database. Then look at the services:

    docker compose ps

`backend`, `worker`, `web`, `db` and `maven-proxy` should all be running. Open http://localhost:8080. The header shows a plain square next to API while the back end answers, and "API down" when it doesn't.

## Step 5: Scan PyGoat

1. Click New scan in the header.
2. Pick pygoat from the list and leave the link field empty. PyGoat is a web application that is vulnerable on purpose, and it is in Sieve's scope file already.
3. Leave the analyzers ticked. SpotBugs is skipped, because PyGoat has no Java.
4. In "Branch, tag or commit", enter `2aa4cc1` to get the version of our evaluation, or leave it empty for the latest one.
5. Click Start scan.

The progress page opens and follows the checkout, the analyzers and the triage. In our run of 16 Dec 2026, with Semgrep, Bandit and Gitleaks on an M1 MacBook with 8 GB of memory, PyGoat at `2aa4cc1` gave 293 findings. The scan took 1 min 26 s and the triage 3 min 15 s, for US$0.65 (docs/evaluation.md, End-to-end runs). Sieve stops a triage run at US$0.20 per finding, so a scan of 293 findings can't cost more than US$58.60. In our runs a finding cost less than US$0.005.

## Step 6: Review a finding and export its report

1. Click Open the review queue on the progress page. It is there as soon as the scan has findings, and verdicts appear while the triage goes on.
2. Type your name in the Researcher field of the header. It is saved with each decision.
3. Open a finding. The page shows the code, the AI's verdict with its reasoning, and the severity.
4. Click Approve or Reject, or Edit to correct the verdict first.
5. For an approved finding, click Report, then Draft the report. Read the text, approve it, pick a format and export it. The file is written to `exports`.

The buttons Approve, Reject and Edit stay disabled until the finding has a verdict.

## Stop, start and update

| To | Run |
|---|---|
| stop Sieve and keep the data | `docker compose down` |
| start it again | `docker compose up -d` |
| apply a change in `.env` | `docker compose up -d` |
| see what the worker is doing | `docker compose logs -f worker` |
| update Sieve | `git pull`, then `docker compose up --build -d`. If plugins/README.md names a new image tag, build that image again (Step 3). |
| delete the database, with every finding and review, and the scanned code | `docker compose down -v` |

`docker compose down -v` can't be undone. It leaves `exports` and the analyzer images alone.

To scan another public repository on GitHub, paste its link on the scan page and give the reason you may scan it. For one on another host, add it to `scope/scope.toml`, as "Scope file" in [README.md](../README.md) describes. Use only public code: Sieve sends parts of it to the LLM providers.

## When something goes wrong

| What you see | What to do |
|---|---|
| `set DATABASE_URL in .env`, or the same for another variable | Step 2 is missing or incomplete. Run `docker compose config -q` again after fixing it. |
| "Triage failed" with "needs the deepseek provider, check its API key" | The key of that model is missing. Set it, or change `SIEVE_TRIAGE_MODELS` (Step 2), run `docker compose up -d`, and click Try again on the scan's progress page. |
| an analyzer fails with `runner_error` | Its image is missing or has another tag. Compare `docker images "sieve-plugin-*"` with Step 3. |
| Gitleaks fails with `exec /bin/sh: exec format error` | We saw this on one Mac with Docker Desktop. Build the image with `docker build --platform linux/amd64 -t sieve-plugin-gitleaks:8.30.1 plugins/gitleaks` and scan again. |
| "API down" in the header | `docker compose ps` shows which service stopped, and `docker compose logs backend` shows why. |
| `password authentication failed` in the logs | The database keeps the password of its first start. Put the old password back in `.env`, or, if you don't need the data, run `docker compose down -v` and start again. |
| `port is already allocated` | Another program uses port 8080 or 8000. Stop it, then run `docker compose up -d`. |
| on Linux, you can't delete a file in `exports` | The back end writes the reports as root. Run `sudo chown -R "$USER" exports`. |
