# Plug-ins

Each folder here is one analyzer, run by the plug-in runner in `backend/app/runner/` through the plug-in contract in docs/interfaces.md: the code read-only at /src, SARIF written to /out, no network.

| Plug-in | Tool | Rules | Image |
|---|---|---|---|
| `semgrep` | Semgrep 1.183.0 | semgrep-rules at commit `16b9e6d`, security rules for Python, Java, JavaScript and TypeScript | `sieve-plugin-semgrep:1.183.0-16b9e6d` |
| `bandit` | Bandit 1.9.4 with the `sarif` extra | built in, all of them | `sieve-plugin-bandit:1.9.4` |
| `eslint` | ESLint 10.14.0, with typescript-eslint 8.72.1's parser and TypeScript 6.0.3 | eslint-plugin-security 4.2.1, its recommended set, on JavaScript and TypeScript files | `sieve-plugin-eslint:10.14.0-security4.2.1` |
| `gitleaks` | Gitleaks 8.30.1 | built in, on every file of the checkout, run with `--redact` | `sieve-plugin-gitleaks:8.30.1` |
| `spotbugs` | SpotBugs 4.10.5 with Find Security Bugs 1.14.0, on classes built with Maven 3.9.16 and JDK 25 | the `SECURITY` category: the Find Security Bugs patterns and the few SpotBugs patterns in it, without the seven endpoint patterns such as `SPRING_ENDPOINT` | `sieve-plugin-spotbugs:4.10.5-fsb1.14.0`, and `sieve-plugin-spotbugs-build:jdk25-3.9.16` for the build step |

## Building the images

`python3 scripts/build_images.py` in the repo root builds the images of the plug-ins in this folder, and gets those of the PoC sandbox (docs/poc.md). A scan never builds or pulls an image. It runs the one named in each `plugin.toml`, and a run whose image is missing fails with the reason `runner_error`. These are the commands for one image at a time, each with the tag from its manifest:

    docker build -t sieve-plugin-semgrep:1.183.0-16b9e6d plugins/semgrep
    docker build -t sieve-plugin-bandit:1.9.4 plugins/bandit
    docker build -t sieve-plugin-eslint:10.14.0-security4.2.1 plugins/eslint
    docker build -t sieve-plugin-gitleaks:8.30.1 plugins/gitleaks
    docker build --target build -t sieve-plugin-spotbugs-build:jdk25-3.9.16 plugins/spotbugs
    docker build --target scan -t sieve-plugin-spotbugs:4.10.5-fsb1.14.0 plugins/spotbugs

Building needs network, to fetch the tool and its rules. Scans don't. The Bandit image installs the exact versions in `plugins/bandit/requirements.txt`, Bandit and every package it needs. The ESLint image installs its npm packages from the committed `package-lock.json` with `npm ci`, and lints with its own `eslint.config.mjs`: it never loads a configuration file, parser or plug-in from the scanned repository, because those are code.

## Adding a plug-in while Sieve runs

The plug-ins in this folder come with Sieve. Another one can be added without changing the repository or restarting anything, on the Analyzers page of the web app (Add or remove, on the scan page), from one of these:

- the page of its folder at a commit on GitHub or GitLab, such as `https://github.com/<owner>/<repository>/tree/<full commit hash>/<folder>`. On GitHub, the `y` key turns the page of a branch into it. A short hash is refused, because Git takes it for a branch or tag of that name if there is one. The repository has to be public, and the commit on one of its branches or tags.
- a zip file of the folder, at most 5 MB, with at most 1,000 files and 20 MB unpacked

The folder has a `plugin.toml`, a `Dockerfile` and whatever the Dockerfile copies, by the same contract as the folders here, with five more rules:

- `adapter` is `sarif`. An upload can't bring an adapter, so its results are read with the mapping that all adapters share (docs/finding-format.md).
- `image` is `sieve-plugin-<name>:<version>`, and `name` isn't one of the plug-ins here. Docker gets the image as `sieve-upload-<ID>:<version>`.
- There is no `[build]` step.
- Every `FROM`, `COPY --from` and `RUN --mount` with `from=` in the Dockerfile writes out an image with its version or digest.
- The Dockerfile has no parser directive at its top, such as `# syntax=`, no here-document (`<<`) and no control characters. They change how Docker reads the lines after them.

An upload that breaks a rule is refused with the reason. Otherwise the worker builds the image, for at most 20 minutes, and the next scan can run the plug-in. The page also turns every plug-in off and on, those in this folder too, and removes an uploaded one with its image. No scan runs a plug-in that is off or removed, and earlier scans keep its runs and findings.

Read the Dockerfile before you add a plug-in. The analyzer itself runs with the runner's limits and without network, but `docker build` runs the `RUN` steps with internet access, and on Docker Desktop they also reach the ports published on your machine, Sieve's among them. `SIEVE_PLUGIN_UPLOADS=off` in `.env` refuses uploads.

The API does the same as the page (docs/interfaces.md, REST API). With the token from `.env`:

    curl -H "Authorization: Bearer <your SIEVE_API_TOKEN>" -H "Content-Type: application/zip" \
      --data-binary @njsscan.zip http://localhost:8000/plugins/zip
    curl -H "Authorization: Bearer <your SIEVE_API_TOKEN>" http://localhost:8000/plugins/uploads

## Runner settings

The worker reads these from its environment. The defaults fit the Compose setup in docs/architecture.md.

| Variable | Default | Meaning |
|---|---|---|
| `SIEVE_DATA_DIR` | `/data` | where the worker mounts the `sieve-data` volume. Checkouts are in `scans/<scan ID>/src`, and each run writes to `runs/<run ID>/`. |
| `SIEVE_DATA_VOLUME` | `sieve-data` | the volume that analyzer containers get folders of, as volume subpaths (Docker Engine 26 or later). Empty means the folders of `SIEVE_DATA_DIR` are mounted as host folders instead, for runs outside the worker container. |
| `SIEVE_BUILD_NETWORK` | `sieve-build` | the network of build steps. It must be an internal bridge network with `com.docker.network.bridge.inhibit_ipv4` set and no IPv6, so that its bridge has no address of the host, or the runner refuses to start a build on it. Compose creates it with `maven-proxy` on it, which is the build's only way to Maven Central: `docker compose up -d maven-proxy` is enough for runs outside the worker. |
| `DOCKER_SOCKET` | the Docker SDK's default | the Docker Engine socket |
| `SIEVE_PLUGINS_DIR` | `/plugins` | the folder with one subfolder and `plugin.toml` per plug-in. Compose mounts this folder there. |
| `SIEVE_SCOPE_FILE` | `/etc/sieve/scope.toml` | the scope file (README.md, "Scope file"), read by the API and the worker |

The API and the worker read `SIEVE_PLUGIN_UPLOADS`. Any value but `on` or an empty one refuses to add plug-ins, also those that are still waiting.

## Tests

`backend/tests/test_runner.py` checks the runner with a fake engine and needs no Docker. `test_runner_docker.py` runs the small test plug-in in `backend/tests/plugin_fixture/` on the real Docker Engine, and is skipped when Docker isn't running. It also builds `maven-proxy` and checks that a build step can open a tunnel to Maven Central through it and to no other host name. `test_semgrep_plugin.py` scans a small vulnerable file with the Semgrep image, and `test_bandit_plugin.py` and `test_eslint_plugin.py` do the same with the Bandit and ESLint images. `test_gitleaks_plugin.py` does the same with the Gitleaks image and a fake key made for the test. All of them are skipped when the image isn't built, which includes CI. `test_plugins_upload.py` adds, turns off and removes the small test plug-in with a fake engine, with each way in and each refusal, and `test_plugins_docker.py` builds and runs it on the real Docker Engine.
