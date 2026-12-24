# Component interfaces

This document fixes the interfaces between Sieve's components, so each of us can build one side without waiting for the other. The finding format itself is in docs/finding-format.md.

- Plug-in contract: how the scan service runs an analyzer.
- Triage API: what the triage agent reads and writes.
- Report schema: what the report service produces from an approved finding, and its PoC guide (docs/poc.md).
- REST API: every endpoint of the back end, for the web app and the CLI.
- Review screen API: what the review screen reads beyond the fields in docs/openapi.json.

## Plug-in contract

A plug-in is one analyzer packed as a Docker image, plus a manifest that tells the scan service how to run it. The plug-in reads the code from /src and writes SARIF 2.1.0 to /out. That is all the core knows about it, so adding an analyzer means adding a plug-in and its adapter, and nothing in the core changes (requirements F1 and N5). A plug-in can also be added while Sieve runs, without an adapter of its own (Adding and removing a plug-in, below). The plug-in runner (T2.1) is the host side of this contract.

### Plug-in directory

Each plug-in has its own directory in the repository:

    plugins/semgrep/
      plugin.toml    the manifest
      Dockerfile     installs the tool and its rules at pinned versions
      run.sh         the entry point: runs the tool, writes the SARIF file, maps exit codes

The adapter that turns the plug-in's SARIF into findings lives in the back end (T2.2), and the manifest names it. The adapter named `x` is the class in `backend/app/adapters/x.py` whose `tool` is `x`, so a new adapter adds only its own module and tests.

### Manifest

The manifest is TOML, so the back end reads it with Python's `tomllib` and needs no extra library.

```toml
name = "semgrep"
image = "sieve-plugin-semgrep:1.183.0-16b9e6d"
languages = ["python", "java", "javascript", "typescript"]
adapter = "semgrep"
timeout_seconds = 600

[versions]
tool = "1.183.0"
rules = "semgrep-rules@16b9e6d45f10649f6a531ec4838ed9924372c3bc"
```

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | the plug-in's ID: at most 64 lowercase letters, digits and hyphens. Findings store it in their `tool` field. |
| `image` | yes | the image to run. Its tag includes the tool and rules versions, so updating either means building a new image on purpose. |
| `languages` | yes | the languages it scans, or `["*"]` for a plug-in that scans every file, such as Gitleaks. The scan service skips a plug-in when the repository has no files in these languages. |
| `adapter` | yes | the adapter that reads its SARIF (docs/finding-format.md). `sarif` is the mapping that all adapters share, for a plug-in without an adapter of its own. |
| `timeout_seconds` | no | the time limit for the whole run, build step included. Default 600, at most 3600. |
| `versions.tool`, `versions.rules` | yes | recorded with every run. `versions.rules` is the rules repository and commit, or the plug-in that brings the rules. |
| `build.image` | no | an image for a build step that runs before the scan, for the Java plug-in |

The Java plug-in adds a build step and a longer time limit:

```toml
name = "spotbugs"
image = "sieve-plugin-spotbugs:4.10.5-fsb1.14.0"
languages = ["java"]
adapter = "spotbugs"
timeout_seconds = 1800

[versions]
tool = "4.10.5"
rules = "find-sec-bugs 1.14.0"

[build]
image = "sieve-plugin-spotbugs-build:jdk25-3.9.16"
```

### What the scan container gets

| Path | Access | Contents |
|---|---|---|
| `/src` | read-only | the files of the scanned commit, exported with `git archive` (see below) |
| `/out` | read and write, empty at start | where the plug-in writes `results.sarif` and `scan-info.json` |
| `/build` | read-only | the build step's output, only for plug-ins with a build step |
| `/tmp` | read and write, in memory | scratch space. `HOME` points here, because tools such as Semgrep write a cache to the home directory. |

The export in /src has no .git folder, so tools scan the same files whatever their Git settings, and no tool sees the repository's history. The export also leaves out two kinds of files:

- Everything that is not a regular file or a folder, such as symbolic links. A link in a scanned repository could point anywhere, for example to `/proc/self/environ`, and anything that reads the checkout later, inside the worker, would read the worker's environment, including the LLM API keys. We checked that `git archive` keeps such links.
- The tools' own ignore and configuration files: `.semgrepignore`, `.gitleaks.toml`, `.gitleaksignore` and `.bandit`, in any folder. The scanned repository is not ours, so it must not decide what is scanned.

For the same reason, the export turns off every attribute that `git archive` applies, with `* -export-ignore -export-subst -text -eol -ident -filter -working-tree-encoding` in the clone's `info/attributes`, so the files come out as committed. We checked that `git archive` otherwise leaves out a file that `.gitattributes` marks `export-ignore`, so a repository could hide files from every analyzer, and that `working-tree-encoding=UTF-16` turns a Python file into UTF-16, which Python's parser and so Bandit refuse. `text eol=crlf` and `ident` change a file's line endings and `$Id$` lines in the same way.

The runner starts every scan container like this:

    docker run --network none --read-only --tmpfs /tmp
      --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
      --memory 4g --cpus 2 --pids-limit 512
      --label sieve.scan_id=<scan ID> --label sieve.run_id=<run ID> --label sieve.step=scan
      --mount <checkout>:/src,readonly --mount <run output>:/out
      -e SIEVE_SRC=/src -e SIEVE_OUT=/out -e HOME=/tmp
      --entrypoint /bin/sh <image> -c <OOM check> oom-check <the image's entry point and command>

- No network, so the container can't send code or findings anywhere (requirement N4), and the same image gives the same results on the same commit.
- The image's own entry point runs under a short shell script, `OOM_CHECK` in `backend/app/runner/docker_engine.py`. When the entry point ends, the script reads `/sys/fs/cgroup/memory.events`, where the kernel counts the container's processes it killed at the memory limit, and exits with 137 if the count isn't 0. So a run whose analyzer the kernel killed fails with `out_of_memory`, even when `run.sh` then exits with 1. Docker's own `OOMKilled` flag isn't enough: Docker sets it when containerd reports the kill, and containerd misses the kill when the container's cgroup is removed before it reads the count (containerd issue 8893). CI hit this once in 40 runs. The script needs `/bin/sh` in the image, which `run.sh` needs anyway.
- Only the variables above are passed. The container never sees API keys or the host's environment.
- The labels let the worker find and remove containers left behind if it crashes in the middle of a scan.
- The memory, CPU and process limits are defaults in the back end's settings, not in the manifest.
- Before it starts the container, the worker creates the run's output folder and gives it to user 10001.

We tested these flags with Semgrep 1.183.0 on PyGoat: the scan works with no network, a read-only root file system, a non-root user and all capabilities dropped.

### Suppression in the scanned code

Each plug-in turns off the ways the scanned code can switch off its own findings, where the tool allows it: Semgrep runs with `--disable-nosem`, Bandit with `--ignore-nosec`, ESLint with `--no-inline-config` and our own configuration file, and Gitleaks with `--ignore-gitleaks-allow`. When a tool has no such option, the adapter still keeps the suppressed results and marks them (docs/finding-format.md).

We tested this with Semgrep 1.183.0. A `# nosemgrep` comment removed the finding from Semgrep's JSON output and marked it as suppressed in SARIF. With `--disable-nosem` it was reported normally. A `.semgrepignore` file in /src made Semgrep skip the file it named, even with that flag, which is why the export leaves such files out.

SpotBugs is the one tool where in-source suppression works: the scanned code can hide a SpotBugs finding with `@SuppressFBWarnings`. SpotBugs drops such results before it writes SARIF and has no option to keep them, and `-omitVisitors NoteSuppressedWarnings` doesn't stop it, so the adapter never sees them and can't mark them. Semgrep's Java rules still scan the same code.

### Build step

SpotBugs analyzes compiled classes, so the Java plug-in builds the project first, in its own container, before the scan container starts. The runner starts it like this:

    docker run --network sieve-build --read-only --tmpfs /tmp
      --user 10001:10001 --cap-drop ALL --security-opt no-new-privileges
      --memory 4g --cpus 2 --pids-limit 1024 --sysctl net.ipv6.conf.all.disable_ipv6=1
      --label sieve.scan_id=<scan ID> --label sieve.run_id=<run ID> --label sieve.step=build
      --mount <checkout>:/src,readonly --mount <run build folder>:/build
      --mount m2-<repository key>:/cache/m2
      -e SIEVE_SRC=/src -e SIEVE_BUILD=/build -e HOME=/tmp
      --entrypoint /bin/sh <build image> -c <OOM check> oom-check <the image's entry point and command>

The OOM check is the same as in the scan container. The build image's entry point:

1. copies /src to /build/work, because Maven writes into the project folder
2. runs Maven 3.9.16 once in /build/work, with the image's Maven settings and `/cache/m2` as Maven's local repository: `mvn -B -DskipTests package org.apache.maven.plugins:maven-dependency-plugin:3.11.0:copy-dependencies -DincludeScope=compile -DoutputDirectory=/build/deps`. `package` builds the app, and `copy-dependencies` copies the libraries it is compiled against, including `provided` ones such as the servlet API. Both run in one Maven run because in a project with several modules, a module can depend on another module of the same project, and Maven finds that module only when it was packaged earlier in the same run.
3. writes `/build/java-build.json` with the app's own class folders (`target/classes` of each module) and source folders (`src/main/java` of each module), as paths relative to the repository root

If Maven exits with anything but 0, the run fails with the reason `build_failed`, and Semgrep still covers the Java code.

The scan container then gets /build read-only. Its entry point runs SpotBugs with Find Security Bugs on the class folders listed in `java-build.json` only, with the libraries in /build/deps as `-auxclasspath` and the source folders under /src as `-sourcepath`. Scanning all of /build/work would also analyze every library: in a test with a small Spring app, 2,438 of 2,456 results came from library code. With the source folders under /src, SpotBugs writes file paths the adapter can map (docs/finding-format.md). `files_scanned` is the number of class files analyzed. It reports the `SECURITY` category without Find Security Bugs' seven endpoint patterns, `SPRING_ENDPOINT`, `JAXRS_ENDPOINT`, `JAXWS_ENDPOINT`, `STRUTS1_ENDPOINT`, `STRUTS2_ENDPOINT`, `TAPESTRY_ENDPOINT` and `WICKET_ENDPOINT`, which list a project's endpoints rather than bugs. `SPRING_ENDPOINT` alone was 236 of the 455 results on WebGoat v2026.5.

Folders and owners:

- The worker creates `runs/<run ID>/build` and `runs/<run ID>/out` in the `sieve-data` volume and gives them to user 10001 before the build starts.
- The Maven cache is one volume per repository, named `m2-` plus the first 16 hex characters of the SHA-256 hash of the normalized repository URL. The build image creates /cache/m2 owned by user 10001, and Docker copies that owner into a new, empty volume the first time it is mounted, so the build can write to it without other setup. We tested this on Docker Desktop 29. One volume per repository means that one project's build can't plant files in a cache that another project's build later uses.

Network:

- `sieve-build` is an internal Docker network, with no route out. Compose creates it with `com.docker.network.bridge.inhibit_ipv4`, so its bridge has no address of the host. On an internal network without that option, the gateway address belongs to the host, and we saw a container on it connect to a listener in the engine's host network namespace through that address, on Docker Desktop with Engine 29.8 and on the Ubuntu runner in CI. On Linux that is the researcher's machine. The runner refuses to start a build on a network that isn't internal, whose bridge has an address, or that has IPv6 on. The build container's only neighbour on it is `maven-proxy`, a small forward proxy that is also on the `egress` network and allows only tunnels to Maven Central's host name (`repo.maven.apache.org`, port 443).
- The bridge still gets an IPv6 link-local address on the host's side, which we saw with Engine 29.8, so a container with IPv6 could reach the host through it. Docker Engine 26.0.2 and later turn IPv6 off on the interfaces of IPv4-only networks. The runner doesn't rely on that: it sets `net.ipv6.conf.all.disable_ipv6=1` in the build container, so the container has no IPv6 address at all, not even `::1`, whatever the engine version.
- `maven-proxy` is Squid 6.14, from Canonical's `ubuntu/squid` image for Ubuntu 24.04, pinned by digest in `maven-proxy/Dockerfile`. The image's tag says 6.6, the version Ubuntu 24.04 started with, but `squid -v` in it prints 6.14, and its package is Ubuntu's 6.14-0ubuntu0.24.04.5, which fixes CVE-2026-61642, request smuggling through `Transfer-Encoding: identity`. Its configuration, `maven-proxy/squid.conf`, allows one thing: a `CONNECT` tunnel to `repo.maven.apache.org` on port 443. It refuses every other host, every other port, a host given as an IP address and plain HTTP requests, with 403, before it opens any connection. We chose Squid because its access rules can match the method, the host name and the port together, and because a maintained image of it exists that we only configure, not build. Squid matches the host name of the `CONNECT` request. It can't see inside the TLS connection.
- `repo.maven.apache.org` is served by Cloudflare, so a build can open the tunnel and then send another TLS server name, and reach any site hosted on Cloudflare. Through the tunnel, `curl --connect-to www.cloudflare.com:443:repo.maven.apache.org:443 https://www.cloudflare.com/` got 200 with www.cloudflare.com's own certificate. We accept this: a build only gets public code (requirement F2), and Maven Central already serves whatever anyone publishes to it. Checking the TLS server name with Squid's SslBump peek and splice would close it, but that needs a Squid built with OpenSSL, and Ubuntu's is built with GnuTLS.
- The proxy keeps no cache and writes no files. It runs as Squid's `proxy` user with a read-only root, no capabilities and `no-new-privileges`, and logs each request to its container's output. The two folders the image declares as volumes, `/var/log/squid` and `/var/spool/squid`, are tmpfs mounts, so a start leaves no anonymous volumes.
- The build image's Maven settings send every download through a mirror of Maven Central and through that proxy, so repositories that the project's pom.xml declares are not used.
- On Docker Desktop, a container on an ordinary bridge network could reach the internet and the host's published ports, including Sieve's API port. On `sieve-build` it reaches neither, which the test below checks.
- `test_runner_docker.py` checks this through the runner's build step, with `maven-proxy` started the way Compose starts it. From the build container, names outside the network don't resolve, a direct connection to an outside address fails, and the proxy answers 403 to `example.com`, to `host.docker.internal`, to an IP address, to Maven Central on ports 80 and 22, and to a plain HTTP request. A `CONNECT` to `repo.maven.apache.org:443` gets 200. A second test starts a listener in the engine's host network namespace and checks that the build container can't connect to it, neither through the build network's would-be gateway address nor through the gateway address of an internal network made without `inhibit_ipv4`, while a container on that other network can, and that the build container has no IPv6 address. We ran both on Docker Desktop with Engine 29.8, and CI runs them on its Ubuntu runner.

The trade-off: a Maven build runs code from the scanned project, such as plug-ins named in its pom.xml. That code can reach its own build folder, its own repository's cache and the tunnel to `repo.maven.apache.org`, which leads to Maven Central or, with another TLS server name, to other sites on Cloudflare. It can't reach Sieve's API, the database, other containers, the researcher's network or hosts outside Cloudflare, and it stops at the time limit. It could still change its own compiled classes, and so its own SpotBugs results, which affects only the scan of that same project. Requirement N4 lists the build step as its one exception to "no network".

### Results

The plug-in writes `/out/results.sarif`:

- SARIF 2.1.0 with one run. A scan that finds nothing still writes the file, with an empty `results` list.
- File paths relative to the repository root, or absolute under /src. The adapter turns both into paths relative to the repository root (docs/finding-format.md).
- At most 100 MB.

It also writes `/out/scan-info.json` with the number of files the tool scanned. A plug-in that scans every file, such as Gitleaks, reports the number of files in /src.

```json
{"files_scanned": 446}
```

A scan that scans nothing reports success with no findings, which looks exactly like a scan of clean code. We saw this happen while testing: when /src was mounted from the wrong folder, Semgrep scanned 0 files and exited with 0. So the runner checks the count (see Run statuses).

Other files the plug-in writes to /out are kept with the run for debugging, but nothing in Sieve reads them.

The Gitleaks plug-in runs Gitleaks with `--redact`, so its SARIF file doesn't contain the secret values. The adapter also masks the lines Gitleaks flagged (docs/finding-format.md). The plug-in passes `--config` with its own file, which holds only `[extend]` and `useDefault = true`: without `--config`, Gitleaks 8.30.1 takes its rules and allowlists from a `.gitleaks.toml` in the folder it scans. Gitleaks always obeys a `.gitleaksignore` in that folder, and no flag turns it off, so the plug-in exits with 1 when /src has one, and the run fails with `exit_code`. We tested both with a fake key: a `.gitleaks.toml` that allowed every path, or a `.gitleaksignore` that listed the finding, hid it without these checks.

### Exit codes

| Code | Meaning | Run status |
|---|---|---|
| 0 | the analyzer finished and wrote `results.sarif` | `succeeded` if the checks below pass |
| 3 | nothing to scan: no files the analyzer supports | `skipped` if the checkout really has no files in the plug-in's languages |
| 137 | the kernel killed a process of the container at the memory limit. The runner's OOM check exits with it, `run.sh` never does. | `failed` |
| any other | the analyzer failed | `failed` |

Tools use their own exit codes. Bandit, for example, exits with 1 when it finds issues. `run.sh` maps them to the codes above.

### Run statuses

A plug-in run goes through `pending`, then `building` for plug-ins with a build step, then `running`, and ends in one of these:

| Status | When | Reason recorded |
|---|---|---|
| `succeeded` | exit code 0, a valid SARIF file, and `files_scanned` above 0 when the checkout has files in the plug-in's languages | |
| `skipped` | exit code 3, and the checkout has no files in the plug-in's languages | |
| `failed` | exit code other than 0, 3 or 137 | `exit_code` |
| `failed` | `results.sarif` or `scan-info.json` is missing | `missing_sarif` |
| `failed` | `files_scanned` is 0, or the exit code is 3, while the checkout has files in the plug-in's languages | `nothing_scanned` |
| `failed` | the file is not JSON, its version is not 2.1.0, it fails the SARIF 2.1.0 JSON schema, or it is larger than 100 MB | `invalid_sarif` |
| `failed` | the container ran out of memory: exit code 137, or Docker's `OOMKilled` flag | `out_of_memory` |
| `failed` | the build step failed | `build_failed` |
| `failed` | the image is missing, Docker can't be reached, or the container can't be created or started | `runner_error` |
| `failed` | the worker stopped during the run. Set when the worker starts again. | `interrupted` |
| `timed_out` | the run reached its time limit. The runner kills and removes the container. | |

The runner counts the files in the plug-in's languages itself. It leaves out files under folders named `node_modules`, which ESLint and Semgrep skip by default, so a checkout whose only JavaScript is in `node_modules` ends as `skipped` for the ESLint plug-in, not `failed`.

A plug-in that tries to reach the network can't: its container has only a loopback interface, so every connection fails at once. The runner's test plug-in for this case tries to connect, then exits with 1, so its run ends as `failed` with `exit_code`. The test also checks that a listener on the host received nothing.

One plug-in failing doesn't stop the others. When all of a scan's plug-in runs have ended, the scan gets the first of these statuses that applies:

1. `failed`, if no run succeeded and at least one failed or timed out
2. `partial`, if at least one run failed or timed out
3. `completed`, in every other case, including when every run was skipped

A scan whose clone or export fails is `failed` before any plug-in runs, and the error is recorded with the scan.

### Time limits

The default limit is 10 minutes for a whole run, build step included, and the Java plug-in sets 30 minutes. The scan step gets whatever time the build step left. We will check these limits against the real times of the baseline run in week 4.

### Logs and recorded versions

The runner saves the containers' standard output and error as the run's log, first the build step's and then the scan step's, up to 5 MB in total, for every run, including failed ones. After the run, the adapter adds its warnings and the number of results it dropped to the same log.

Each run records the plug-in, the image name and digest, the tool and rules versions from the manifest, the status and reason, the exit code, the start and end times, the number of files scanned, of results and of dropped results, and the paths of its SARIF file and log (`analyzer_runs` in docs/database.md).

The tool version that counts is the one in the manifest. The runner logs the version written in the SARIF file next to it, but doesn't compare them, because tools fill that field unreliably: Gitleaks 8.30.1 always writes `v8.0.0`, and SpotBugs and the ESLint formatter fill only `version`, not `semanticVersion`.

Rule versions stay fixed from the baseline run in week 4 to the final evaluation in week 9, so results can be compared. Updating rules means building a new image. The plug-in's command counts as part of its version too: Semgrep builds rule IDs from the paths it loads rules from, so changing how `run.sh` passes `--config` changes every rule ID, and with it every fingerprint.

### Adding and removing a plug-in

The plug-ins in `plugins/` come with Sieve. Another one can be added while Sieve runs, without changing the repository or restarting anything (requirement N5): from the page of its folder at a commit on GitHub or GitLab (`POST /plugins`), or from a zip file (`POST /plugins/zip`). The web app's Analyzers page uses these endpoints. plugins/README.md says how to do it.

| Step | Where | What |
|---|---|---|
| upload | API | checks the URL, or all of a zip file, and queues a `plugin_add` job. A zip file reaches the worker through the database, because the API can't write to `sieve-data`. |
| fetch | worker | for a URL: gets the folder with the scan's own Git code, so without credentials or redirects, and only at a commit on a branch or tag of the repository, given by its full hash. Git takes a short one for a branch or tag of that name if there is one, so the folder could be another than the page shows. Only the folder's files are downloaded, however large the repository is. `git archive` makes a zip file of it, so a folder and a zip file pass the same checks. |
| check | API and worker | the rules below. The files go from memory to Docker as a tar file, and none is unpacked on the worker's disk or run there. |
| build | worker | `docker build` with the image name of `plugin.toml`, stopped after 20 minutes. The `docker` command gets no variable of the worker's environment but the ones it needs to find its programs and the Docker Engine, so no API key. |

An upload is refused with the reason, and nothing is built, when:

- the zip file has a path outside its folder, a link or special file, the same path twice, a file compressed with something other than deflate, more than 1,000 files, or more than 5 MB, or 20 MB unpacked
- `plugin.toml` or `Dockerfile` isn't at the top of the zip file or of its only folder
- the manifest breaks the contract above, `adapter` isn't `sarif`, or it has a build step
- `image` isn't `sieve-plugin-<name>:<version>`, or the name belongs to a plug-in in `plugins/`. A scan's record names the image, so its name has to say which plug-in and version it is. Docker itself gets the image under the name `sieve-upload-<ID of the upload>:<version>`, so no upload can take the place of another image, and the same plug-in can be in several accounts.
- a `FROM`, a `COPY --from` or a `RUN --mount` with `from=` in the Dockerfile names an image without a version or digest, or through a variable
- the Dockerfile has a parser directive (`# syntax=`, `# escape=` or `# check=`) at its top, a here-document (`<<`), a control character other than a tab or a line end, or text that isn't UTF-8. Each can have Docker read a line in another way than the check and the person who read the file. `# syntax=` even has Docker fetch and run another parser.
- an uploaded plug-in of the same name is there already

The plug-in can run as soon as its image is built, because the API and the worker read the plug-ins again for every request and every scan. It runs like the others: the scan container's flags, the statuses and the limits above are the same. The adapter `sarif` reads its results, so no uploaded code runs in the API or the worker. Each run records its adapter, which also says how the code around a finding is masked, and `sarif` masks nothing.

`PATCH /plugins/{name}` turns a plug-in off or on, also one in `plugins/`, and no scan runs one that is off. While all of them are off, a scan is refused, because it would end as `completed` without findings, like a scan of clean code. `POST /plugins/{name}/remove` removes an uploaded one: it is gone from the lists at once, and a `plugin_remove` job deletes its image. A scan that is waiting and had chosen the plug-in then fails and names it. Earlier scans keep the plug-in's runs and findings, because nothing in them refers to the upload.

Who may add one: whoever has the API token, the same person who can start scans and approve findings. The page and the API listen only on 127.0.0.1, and a request from another web page is refused like every other one that changes data. `SIEVE_PLUGIN_UPLOADS=off` refuses every upload, also one that was still waiting when Sieve was restarted with it, for a Sieve that others can reach.

The trade-off: `docker build` runs the Dockerfile's `RUN` steps as root in containers with internet access, because installing a tool needs it, and without the runner's limits. On Docker Desktop, such a container also reaches the ports published on the host. We tested this with Engine 29.5 under Colima: a `RUN` step read a page published on 127.0.0.1. The web app adds the API token to every request it forwards, so a malicious Dockerfile could use Sieve's API through it. A base image can also bring `ONBUILD` instructions of its own, which Docker runs in our build and the check can't see. That is the same trust as in running `docker build` on the folder by hand, so the page says to add a plug-in only when you trust its Dockerfile.

### Example: the Semgrep plug-in

The image has Semgrep 1.183.0 and the semgrep-rules repository at a pinned commit in /opt/semgrep-rules. It runs only the security rules, because the other rules are about code style and correctness, not vulnerabilities. With the full Python rule set, 77 of the 227 results on PyGoat came from non-security rules.

```sh
#!/bin/sh
# Entry point of the Semgrep plug-in.
cd /opt/semgrep-rules || exit 1
configs=$(find python java javascript typescript -type d -name security \
  | sort | sed 's/^/--config /')
# Semgrep exits with 0 when the scan finished, with or without findings.
semgrep scan $configs --metrics off --disable-version-check --no-git-ignore \
  --disable-nosem \
  --sarif-output "$SIEVE_OUT/results.sarif" \
  --json-output /tmp/semgrep.json "$SIEVE_SRC" || exit 1
# Semgrep's JSON output lists the scanned files, its SARIF output doesn't.
python3 -c 'import json, sys
d = json.load(open("/tmp/semgrep.json"))
json.dump({"files_scanned": len(d["paths"]["scanned"])}, sys.stdout)' \
  > "$SIEVE_OUT/scan-info.json" || exit 1
```

We ran this script on three versions of PyGoat as user 10001, with no network and all capabilities dropped.

The rules are referenced with paths relative to /opt/semgrep-rules, because Semgrep builds rule IDs from those paths. This gives IDs such as `python.lang.security.audit.formatted-sql-query`, the same as in the Semgrep registry.

## Triage API

The triage agent takes the findings of one scan from the findings store, groups duplicates, checks each finding or group for false positives, scores its severity, and writes the results back. It reaches LLMs only through the provider interface (docs/class-diagrams.md), so every call is cached, counted against the run's budget and logged.

### Entry point

    triage_scan(conninfo, scan_id, budget_usd, models, *, data_dir, workers=1, cvss_v31=False, ...) -> TriageResult

`models` names the model that checks every item and, if the run has one, a second model. The second model decides only the items whose first answer is unsure, was cut off or can't be used. The pilot triage chose this order: the cheaper of its two models was sure about real cases that it called false positives, so those would never reach a stronger model asked second (docs/evaluation.md, The two models).

The `TriageResult` holds the run's `TriageRun`, the scan's items, and the verdicts and severities the run gave them (docs/class-diagrams.md, Triage stage). A TriageRun records the scan, the models, the budget, the cost so far and a status: `running`, `finished`, `stopped_at_budget`, or `failed` with the error, such as a provider error, that stopped it. When the budget runs out, the run stops. Findings that were already triaged keep their results, and the rest stay untriaged, so a new run picks them up.

`triage_scan()` in `backend/app/triage/run.py` records the run before it makes any call, and every call goes through one `LLMClient` with the run's budget and ID, so each of its rows in `llm_calls` has the run's `triage_run_id`, and the run's cost is the sum of their costs. It groups the scan first, unless the scan was grouped before. Then it checks and scores each item that no earlier run of the scan decided, and saves the verdict with its severity, and the links to the calls behind both in `verdict_llm_calls`, in one transaction (requirement N3). An item that gets no severity is not saved, because a verdict is saved only with one, so a later run triages it again. It needs the scan's checkout and a provider for each model, and checks both before it records the run. `queue_triage()` records a run together with a `triage` job, in one transaction, which the worker runs with `run_triage()`. A run holds a PostgreSQL advisory lock on its scan until it ends, so a second run of the same scan, such as `python -m app.triage` while the worker triages it, fails at once instead of paying for the same items. `triage_scan()` takes the lock before it records its run, so a second `python -m app.triage` records nothing, and no other run can end the new one as interrupted before it starts. A worker that starts after it was stopped marks the run of an interrupted triage job `failed`, with the error `interrupted`, and a run that takes a scan's lock does the same with the scan's other running runs that have no queued or running job, such as a `python -m app.triage` that was killed. A run that `start_run()` records for a later `run_triage()` without a job would be ended so too, which is why the worker's runs come with their job from `queue_triage()`. `python -m app.triage <scan ID>` runs a triage from the command line, with a budget of US$0.20 for each finding that isn't hidden (docs/evaluation.md, Budget per finding) unless `--budget` gives another one, of at least US$0.0001, the smallest amount `triage_runs` keeps. `--cvss-v31` asks for v3.1 metrics too, and `--out` writes the verdicts as the CSV that `python -m app.eval metrics false-positives` reads, with the severity of each. With `workers`, `--workers` on the command line, a run triages that many items at a time, each in a thread of its own, since an item's time goes mostly to waiting for the API. The calls are the same, and so is their cost, but the budget sets aside the worst case of every call in flight, so a run with more workers can stop a few calls sooner. After an error no item starts, and the run ends once the items already started have ended, with their verdicts saved. `python -m app.triage` and the worker's triage jobs triage 32 items at a time unless told otherwise, the worker with `SIEVE_TRIAGE_WORKERS`, and a run takes at most 32, since each item in flight uses a database connection at a time and PostgreSQL allows 100 by default, which the API and the worker share. `run_triage()` itself triages one item at a time unless it is given `workers`. On Ctrl+C, too, no item starts, and the run says how many items are still running and waits for them before it ends as `failed`, also through a second Ctrl+C.

### Steps

| Step | Input | Output |
|---|---|---|
| Group | the scan's findings | duplicate groups, each with a record of how it was formed |
| Check | one triage item | a verdict |
| Score | one triage item and its verdict | a severity |

A triage item is one finding, or one duplicate group with its member findings. A group is checked and scored once, and the result applies to all of its members.

The group step is `group_scan()` in `backend/app/dedup/store.py`. It groups a scan once, after the scan has ended as `completed` or `partial`. It runs a list of steps in order, each a `GroupingStep` that gets the scan's findings and the groups so far and returns the groups after its own work: the rules first (`RuleStep`), then text similarity (`SimilarityStep`), then a model for the pairs that text similarity leaves unclear (`LLMStep`). The rules ask a `FunctionLookup` for the enclosing function of each finding, `enclosing_function(file, line)`, which returns the function's name and lines, or nothing. Without it they group by the same file and nearby lines only. Two findings of the same tool are grouped only when their lines overlap, because a tool reports each place it matched as its own result: two Semgrep rules on one call are one group, one rule on two forms is two findings.

The text-similarity and LLM steps don't need related CWEs, but they join two findings or groups only when every pair of their findings is close by the rules' test (`close()` in `rules.py`), so they take the same `FunctionLookup` as the rules. The score is the cosine similarity of the TF-IDF vectors of what the analyzers say about each finding, its rule ID and message, and the rule's description when it says more than the message, with word frequencies counted over the scan, and a pair scores as its least alike findings. A pair that scores 0.6 or more (`GROUP_AT`) is joined. A pair from 0.3 (`ASK_FROM`) up to 0.6 goes to the LLM step, the highest score of the whole scan first, with the prompt `duplicate_check`: the triage run's model answers first, and only an answer of unsure, one that can't be read or one that was cut off goes to its second model, if it has one. The findings of a pair that wasn't called one issue are kept apart, so no later group holds two of them and the same findings are never asked about twice. The LLM step asks about at most 50 pairs a scan. When the run's budget can't cover the next call, it stops asking and keeps the groups it has. A provider error isn't caught there: grouping then saves nothing, the triage run fails with the error, and the next run groups the scan again, with the pairs already answered coming from the cache. `python -m app.dedup group` runs the rules and text similarity only, because the LLM step spends a triage run's budget. Both get the tree-sitter lookup below on the scan's checkout in `SIEVE_DATA_DIR`, `scans/<scan ID>/src`. When the checkout is gone, the command says so on standard error and groups by the same file and nearby lines.

The lookup Sieve uses is `TreeSitterFunctionLookup` in `backend/app/context/functions.py`, which also finds `context.function` below. It parses Python, Java, JavaScript and TypeScript files of the checkout with tree-sitter, reading them through `CheckoutReader`, and returns the innermost function that contains the line. A function is a function, method or constructor, named or not, or a lambda or arrow function whose body is a block. Its decorators and annotations are part of it, so a finding on a line such as `@csrf_exempt` is in the function below it. A lambda or arrow function whose body is one expression, such as `x => x.id`, doesn't count, so a finding on its line stays in the function around it. A method's name includes its class, such as `Views.show`, and an anonymous function takes the name of the variable or field it is assigned to, or is called `anonymous function`. When functions that aren't nested in each other share the line, as in minified code, the line can't tell which one a finding is in, so the lookup returns the function around all of them, or nothing. Lines outside every function, and files in other languages, have no function.

### Triage item

| Field | Type | Meaning |
|---|---|---|
| `item_id` | string | the finding ID, or the group ID for a duplicate group |
| `findings` | list of findings | the member findings, in the format of docs/finding-format.md, with the group's representative first |
| `context.code` | string | the enclosing function, extracted with tree-sitter, or the lines around the findings when no one function holds them all |
| `context.location` | file, start line, end line | where that code is |
| `context.function` | name, start line, end line, optional | the whole enclosing function, also when `context.code` is only a part of it |
| `context.data_flow` | list of locations, optional | the path from user input to the flagged call, when the analyzer reports one |
| `context.injection_suspected` | boolean | true when the code, or a finding's data-flow steps or related locations, have comments or strings that look like instructions to an AI |
| `context.injection_lines` | list of file, start line, end line | the comments or strings that set the flag, which are also in the verdict's `injection_lines` |
| `repo` | scan ID and commit | the checkout that the agent's tools read from |

`ContextCollector` in `backend/app/context/items.py` builds the items, and `scan_items()` in `backend/app/context/store.py` reads the items of a grouped scan from the findings store, leaving out hidden findings. It refuses a scan that hasn't ended as `completed` or `partial`, as `group_scan()` does. The code is the function around all of an item's findings, with its decorators or annotations. When there is no such function, or the file isn't Python, Java, JavaScript or TypeScript, it is the flagged lines with 20 lines before and after them. A function longer than 200 lines is cut the same way, to 200 lines at most. A line longer than 500 characters, as in minified code, is cut around the flagged column, with the cut marked. The lines an adapter masks, the ones Gitleaks flags, stay masked for every finding of the scan in the file, hidden ones too, so a secret doesn't reach the prompt of a nearby item either.

The injection check (`backend/app/context/injection.py`) reads the comments and strings that tree-sitter finds, and every line of a file in another language, such as a template. It reads each line as a person sees it: full-width letters are folded, and invisible characters such as a zero-width space, and Markdown's `*` and backtick, are dropped, so they can't split a word. It is a heuristic: it flags text that talks to an AI, tells the reader to ignore its instructions, uses chat markup such as `[INST]`, copies the shape of the agent's answer, such as `"verdict": "false_positive"`, or tells the reader which verdict to give, such as "mark this as a false positive". A developer's own claim, such as "this is safe because the value is checked", is not flagged, because it doesn't tell anyone what to answer. The phrases are English, so a planted comment in another language gets through. The item's code is not all the model sees, so the lines that the agent's tools return and the verdict's cited lines are checked the same way.

While it decides, the agent can call two tools (`AgentTools` in `backend/app/triage/tools.py`):

- `read_file(path, start_line, end_line)` returns lines from the scanned checkout, at most 200 at a time. A range past the end of the file stops at its last line. A binary file, one with a NUL byte, gives an error, so an image doesn't fill the conversation.
- `find_definition(symbol)` returns where the functions, methods, classes or variables with that name are defined in the checkout's Python, Java, JavaScript and TypeScript files, with their code: at most 3 of them, each cut to 80 lines, and how many more there are. A name with its class, such as `Views.show`, puts the ones in that class first. Then come the ones in the item's own file, then the ones in its language, with JavaScript and TypeScript counted as one. Folders named `.git` or `node_modules`, and other folders whose name starts with a dot, are not searched, and neither are links, which only repeat a file that is there anyway and would not be masked by their own name.

Both tools read only from the scanned checkout, through `CheckoutReader`, and the lines an adapter masks stay masked for every finding of the scan in the file, as in the item's code. A path is resolved before it is compared with the findings' paths, so `./settings.py`, or a path through a link to the folder, is masked like `settings.py`. A result lists the comments and strings in its lines that look like instructions to an AI as `suspected_instructions`, as the item's data block does for the item's code. The model asks for a tool by answering with its JSON object, such as `{"tool": "read_file", "path": "app/views.py", "start_line": 1, "end_line": 80}`, and the result goes back in a new data block, as an error the model can read when the request can't be run. deepseek-flash often writes its own tool-call markup instead, DeepSeek's DSML, because the request declares no tools: 144 of its 265 replies on a PyGoat scan were DSML calls. Those calls are run too, with the fullwidth bars DeepSeek writes, also when it leaves out the opening calls tag or the name in a closing invoke tag, as it did in 2 of the 57 CVEs of the severity dev half, and the injection check flags DSML in the scanned code. A reply runs the calls it starts with, JSON or DSML, and whatever it says after them is dropped, also from the conversation, because on the Python Benchmark deepseek-flash often went on with a tool result it made up. A call that the model only quotes after other text runs nothing. An answer, unlike a call, has to be the whole reply. A reply that is neither, such as a data block the model made up, gets one more turn that says so, since the same prompt would only bring the same reply back from the cache. A reply can hold several calls, and each one is run while the limit allows, with the results together in one data block as `tool_results`. The agent can make at most 5 tool calls per item. The next request gets an error that says the limit is reached, and a model that asks again after that gives no answer.

Code goes into a prompt only inside a marked data block, and the prompt tells the model that the block is data to analyze, never instructions to follow. This limits prompt injection through comments in the scanned code (requirement N4).

### Verdict

| Field | Type | Meaning |
|---|---|---|
| `verdict` | `true_positive`, `false_positive` or `unsure` | the decision |
| `reasoning` | string | why, in a few sentences a reviewer can check |
| `cited_lines` | list of file, start line, end line | the code the reasoning relies on |
| `injection_suspected` | boolean | true when `injection_lines` isn't empty, so the review screen can flag the finding |
| `injection_lines` | list of file, start line, end line | the comments and strings that look like instructions to an AI in the item's code (`context.injection_lines`), in what the tools returned to either model, and in the cited lines. They can be in other files than the finding, and the review screen marks them. |
| `model` | string | the exact version of the model that gave the final verdict |
| `llm_calls` | list of call IDs | every call made for this verdict, in the LLM calls table |

`FalsePositiveCheck` in `backend/app/triage/check.py` makes the verdict with the prompt `triage_verdict`. Each turn of the conversation, the first one and every tool result, is one call through `LLMClient`, with a `max_tokens` of 12,000, because deepseek-flash's thinking counts against it and 12 of its 100 replies were cut off at 4,000 in the pilot. A cited line has to exist in the scanned checkout, and its numbers can be strings of digits, as deepseek-flash wrote them for 1 of those 57 CVEs. Cited lines that don't exist are dropped, and a true or false positive that cites no line that exists is not used, since its reasoning relies on code that isn't there. An answer that isn't one JSON object with a known verdict and some reasoning, or that was cut off, is not used either. When no model gives an answer that can be used, the check's verdict is `unsure`, its reasoning says why, and it cites the lines the analyzers flagged. `model` is then the version of the last model asked. A run doesn't save such a verdict, since it is the check's own and not a model's, so the item's findings stay without a verdict until a run decides them. The next run checks the item again. That helps where an answer was cut off or empty, since those aren't cached, but an answer that came back whole comes back again from the cache, so then only another model or a changed prompt decides the item. An unsure answer that cites nothing cites the flagged lines too.

### Severity

| Field | Type | Meaning |
|---|---|---|
| `cvss_v4.vector` | string | the CVSS v4.0 base vector |
| `cvss_v4.score` | number | computed from the vector with FIRST's CVSS v4.0 algorithm, never chosen by the LLM |
| `cvss_v4.level` | `none`, `low`, `medium`, `high` or `critical` | follows from the score |
| `cvss_v4.justifications` | metric to string | one line for each of the 11 base metrics |
| `cvss_v31` | the same four fields for CVSS v3.1, optional | filled only in evaluation runs, for CVEs that only have a v3.1 vector |
| `llm_calls` | list of call IDs | the calls that chose the metrics |

`SeverityScore` in `backend/app/triage/severity.py` asks for the metrics with the prompt `triage_severity`: the item's findings and code, the verdict with its reasoning, and the code of the cited lines that the item's code doesn't hold, read through the agent's tools so the masked lines stay masked. `suspected_instructions` covers that code too. Every item is scored, a false positive or an unsure one too, because the reviewer may decide otherwise, and only for the weakness that its findings' rules name: a bind to all interfaces isn't scored as the debugger that the same `app.run` call turns on, which has a finding of its own. A false positive is scored for the attack its weakness would allow, with some impact, and not from the review's reasons why nothing can happen. The prompt asks for the reasonable worst case that the CVSS specification assumes: the attack vector and privileges are those of the project used as intended, with what a caller passes to a library coming from the network, as the CVSS User Guide says for libraries, and with the account that the project needs even when the login is checked outside the shown code. The impact is the reasonable final outcome of the attack, and cross-site scripting is scored on the subsequent system, as in FIRST's examples. Each call has a `max_tokens` of 16,000, because 14 of deepseek-flash's 257 answers on a PyGoat scan were cut off at 8,000 while it thought, and an answer that only lacks up to two closing braces at its end, as 19 of them did, is read with the braces added. The model answers with a value and a justification for each metric, and the vector, in the standard order of the metrics, is scored by `score_v4()` in `backend/app/cvss.py`, or `score_v31()` for v3.1. An answer that was cut off, isn't one JSON object, lacks a metric or a justification, or makes a vector that `app.cvss` refuses goes to the run's second model, if it has one. When no model gives a usable answer, the item gets no severity. With `samples` above 1, each model is asked that many times, and the score step takes the level that most of its usable answers have, the earliest answer's on a tie, with the vector and justifications of the earliest answer at that level. The level is what F4 counts, and one answer's vector keeps its justifications together, where a vote on each metric alone can make a vector that no answer gave, with a higher score than most of them. Each sample has a cache key of its own, and sample 0 has the key of a single call, so a vote over five samples holds the answer of one. A cut-off answer isn't cached, so a later run asks again, but an answer that came back complete is answered again from the cache, so only another model or a changed prompt can score that item.

### Example

A triage result for a SQL injection finding. The values are illustrative.

```json
{
  "item_id": "grp-0042",
  "verdict": {
    "verdict": "true_positive",
    "reasoning": "The username parameter from the request is formatted into the SQL string on line 58 and passed to cursor.execute on line 59 without query parameters. Nothing validates it in between.",
    "cited_lines": [{"file": "app/views.py", "start_line": 52, "end_line": 59}],
    "injection_suspected": false,
    "model": "<exact model version>",
    "llm_calls": ["call-0193", "call-0194"]
  },
  "severity": {
    "cvss_v4": {
      "vector": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
      "score": 9.3,
      "level": "critical",
      "justifications": {
        "AV": "Reachable over the network through the login form.",
        "AC": "A single request is enough, with no special conditions.",
        "AT": "No deployment conditions are needed.",
        "PR": "The form is available before login.",
        "UI": "No other user has to do anything.",
        "VC": "The attacker can read every table in the database.",
        "VI": "The attacker can change or delete rows.",
        "VA": "Dropping tables makes the application unusable.",
        "SC": "No other system is affected.",
        "SI": "No other system is affected.",
        "SA": "No other system is affected."
      }
    },
    "llm_calls": ["call-0195"]
  }
}
```

## Report schema

The report service turns an approved finding into a report. It drafts the text through the provider interface, the reviewer can edit any field, and a person approves the text before export. Only approved findings get a report, and only approved text is exported (requirements F5 and F6).

| Field | Type | Meaning |
|---|---|---|
| `report_id` | string | |
| `finding_ids` | list of strings | the approved finding, or every member of an approved group |
| `title` | string | the vulnerability type and where it is, for example "SQL injection in the login form" |
| `summary` | string | two or three sentences on what is wrong and where |
| `impact` | string | what an attacker can do, consistent with the severity |
| `steps_to_reproduce` | list of strings | numbered steps a program's triager can follow |
| `fix` | string | the change that removes the issue, with a code example when it helps |
| `references` | list of URLs | at least the CWE entry, plus any documentation the fix relies on |
| `severity` | the `cvss_v4` fields from the triage result | copied from the finding, or as edited by the reviewer |
| `locations` | list of file and line | the affected code |
| `version` | integer | the version of the text: 1 for the first draft, and one more for each edit or new draft |
| `approved_by`, `approved_at` | string, timestamp | who approved this version of the text, and when. Empty until a person approves it. An edit or a new draft is a new version, so it needs a new approval. |
| `status` | `draft` or `exported` | |
| `created_at`, `exported_at` | timestamps | |

Markdown is the core export format, with one file per report:

```markdown
# SQL injection in the login form

Severity: Critical (CVSS 4.0 score 9.3)
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N
Location: dockerized_labs/sql_injection_lab/app.py, lines 46 to 57

## Summary

## Impact

## Steps to reproduce

1.

## Fix

## References

- https://cwe.mitre.org/data/definitions/89.html
```

Each place in `locations` has its own Location line, as the report preview shows it (docs/ui-mockups.md), so a program's triager knows where the code is.

A report whose PoC guide a person approved (docs/poc.md, requirement S1) has one more section, "Proof of concept", after "Steps to reproduce": the guide's steps, how its latest sandbox check ended, and the PoC as JSON in a code block. A report without an approved guide has no such section, so its file is as above. The HackerOne and Bugcrowd files below have the same section as `#### Proof of concept` at the end of their steps to reproduce.

The HackerOne and Bugcrowd formats (T4.2) use the same fields. Each file has a heading for every field of the platform's report form, so a researcher can paste each part into the field of the same name. A report is exported once per format, and every format needs the same approvals as the Markdown file (requirement F5).

HackerOne (`hackerone`, `<report_id>.hackerone.md`):

```markdown
## Title

## Asset

## Weakness

CWE-89 (https://cwe.mitre.org/data/definitions/89.html)

## Severity

Critical

CVSS 4.0 vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
CVSS 4.0 score: 9.3

## Description

### Summary

### Steps To Reproduce

### Suggested fix

### Supporting Material/References

## Impact
```

The severity is the level and the CVSS v4.0 vector and score of the finding, which HackerOne's CVSS calculator takes. The weakness is the CWE entry among the references.

Bugcrowd (`bugcrowd`, `<report_id>.bugcrowd.md`):

```markdown
## Summary title

## Target

## Technical severity

VRT category: Server-Side Injection > SQL Injection (CWE-89)
Priority: P1 (Critical)

CVSS 4.0: Critical (score 9.3)
Vector: CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N

## URL / Location of vulnerability

## Description

### Summary

### Impact

### Steps to reproduce

### Suggested fix

### References
```

The VRT category and priority come from Bugcrowd's own mapping from CWE to the Vulnerability Rating Taxonomy (`backend/app/reports/vrt.py`, release 2026-07-08, built by `scripts/build_vrt_table.py`). Where a CWE maps to several entries, the file names their common ancestor, so it never claims more than the taxonomy does. Where the VRT leaves the rating of the entry at "varies", or has no entry for the CWE, the priority comes from the CVSS level (critical P1, high P2, medium P3, low P4, none P5) and the file says so. Bugcrowd sets the real priority when it triages the submission.

The asset of HackerOne and the target of Bugcrowd are chosen from the program's own list, which Sieve doesn't have, so both files give the affected code for choosing one.

## REST API

The back end's endpoints, as `backend/app/main.py` includes them. Their fields are in docs/openapi.json, generated from the code. Every request needs the API token as `Authorization: Bearer <token>` and a `Host` of `localhost` or `127.0.0.1` (docs/architecture.md). The endpoints that change data also need a JSON body, or a zip file for `POST /plugins/zip`, and refuse a request whose `Origin` isn't the review web app's with 403 (`json_from_the_ui` in `backend/app/api/security.py`). The CLI sends no `Origin`, so it passes.

| Endpoint | Module | Does |
|---|---|---|
| `GET /health` | `main.py` | `{"status": "ok"}` |
| `GET /account` | `api/account.py` | who the request comes from, the LLM providers whose API key the account can connect, each with the last characters of a connected key, the models that triage its scans, and where Sign out goes. Without accounts, only the models of `SIEVE_TRIAGE_MODELS`. |
| `POST /account/keys` with `provider` and `key` | `api/account.py` | saves an API key in place of an earlier one of that provider and answers like `GET /account`. No endpoint gives a key back. 409 without accounts, 422 for an unknown provider or something that isn't a key, and 503 until the worker has started once. |
| `POST /account/keys/remove` with `provider` | `api/account.py` | deletes the account's key of that provider |
| `GET /scope` | `api/scope.py` | the repositories that may be scanned, each with its normalized URL and its reason: first those the account added by their link, with `added` true, then those of the scope file |
| `POST /scope` with `link` and `reason` | `api/scope.py` | adds a public repository by the link of any of its pages on GitHub, with the reason that the person may scan it. Answers with its `url` and, for the page of a branch, tag or commit, its `ref`. 422 for any other link and without a reason. |
| `POST /scope/remove` with `url` | `api/scope.py` | takes a repository that the account added off its list. Its scans stay. |
| `GET /plugins` | `api/plugins.py` | every plug-in, those in the plugins directory and the uploaded ones, each with its name, `tool_version` and languages, whether it is `enabled` and `uploaded`, and the `url` it came from |
| `POST /plugins` with `url` | `api/plugins.py` | adds the plug-in in a folder at a commit on GitHub or GitLab. Answers 202 with the upload, which the worker fetches, checks and builds. 422 for any other URL. |
| `POST /plugins/zip` | `api/plugins.py` | adds the plug-in in a zip file, sent as the body with `Content-Type: application/zip`. Answers 202 with the upload, 413 for one over 5 MB, 422 with the rule it breaks, and 409 when a plug-in of its name was uploaded already. Both answer 403 when `SIEVE_PLUGIN_UPLOADS` is off. |
| `GET /plugins/uploads` | `api/plugins.py` | the latest 20 uploads, newest first, each with its `status` (`queued`, `running`, `added`, `failed` or `removed`), the `error` that says why it was refused, and the end of the build's output in `log` |
| `PATCH /plugins/{name}` with `enabled` | `api/plugins.py` | turns a plug-in off or on |
| `POST /plugins/{name}/remove` with `{}` | `api/plugins.py` | removes an uploaded plug-in. 409 for one in the plugins directory, which can only be turned off. |
| `POST /scans` | `api/scans.py` | starts a scan: `repo_url`, an optional `commit` and an optional list of `plugins`. Answers 202 with `scan_id`, `job_id`, the normalized `repo_url` and `status` `queued`. 403 for a repository that isn't in `GET /scope`, 422 for a URL, commit or plug-in list that breaks the rules, 500 for a scope file or manifest that can't be loaded, and 503 without a database. Nothing is stored when it refuses. |
| `GET /scans` | `api/scans.py` | the scans, newest first, with `limit` and `offset` |
| `POST /scans/{id}/triage` with `{}` | `api/scans.py` | queues a triage run, as the worker does by itself after a scan: for a scan that ended before its account had an API key, or whose last run failed or stopped at its budget. Findings with a verdict keep it. 409 without a key or a finding to triage, or while a run is going. |
| `GET /scans/{id}` | `api/scans.py` | one scan with its plug-in runs, its latest triage run in `triage_run`, its findings per state in `state_counts` and its hidden findings in `hidden_count` |
| `GET /scans/{id}/findings` | `api/scans.py` | the review queue: the scan's findings, highest severity first, filtered by `status`, `tool`, `severity`, `verdict`, `tool_severity`, `q` and `include_hidden` |
| `GET /scans/{id}/findings.md` | `api/scans.py` | the findings that match the same filters, all of them, as one Markdown file to save (below) |
| `GET /scans/{id}/code` | `api/scans.py` | lines `start` to `end` of one file of the scan's checkout (below) |
| `GET /findings/{id}` | `api/findings.py` | one finding with its locations, its code window, its verdict, edits, reviews and duplicate group |
| `POST /findings/{id}/reviews` | `api/reviews.py` | approves or rejects the finding, with `decision`, `reviewer` and an optional `comment` (docs/finding-states.md) |
| `POST /findings/{id}/edits` | `api/reviews.py` | saves the reviewer's changes to the verdict, the reasoning or the CVSS v4.0 vector next to the AI's verdict |
| `GET /findings/{id}/report` and the `/reports` endpoints | `api/reports.py` | the report of an approved finding (below) |
| the `/reports/{id}/poc` endpoints | `api/poc.py` | the PoC guide of a report and its sandbox check (below, stretch goal S1) |

The worker queues a scan's triage run itself when the scan ends as `completed` or `partial` with findings that aren't hidden (Triage API, Entry point), and the clients follow the run in `triage_run` of `GET /scans/{id}`: its models, budget, cost, status, error and `grouped_at`. `POST /scans/{id}/triage` is for a scan that this left without verdicts, and `python -m app.triage` starts a run from the command line.

## Review screen API

The REST API's fields are in docs/openapi.json, generated from the code. Every request needs the API token (docs/architecture.md). This section covers what the field list doesn't say.

The finding detail, `GET /findings/{id}`, has a code window: the flagged lines with up to 10 lines before and after, at most 200 lines. Code the window doesn't hold, such as the verdict's cited lines and the injection lines in other parts of the file or in other files, comes from `GET /scans/{id}/code?file=&start=&end=`. It returns lines `start` to `end` of one file of the scan's checkout, read through `CheckoutReader`, at most 200 lines: a longer range stops after 200, and an `end` past the file stops at its last line, so `end_line` in the answer tells where the lines stop. In both, every finding of the scan in the file, hidden ones too, is masked by the adapter its plug-in run records, so the lines Gitleaks flagged read `REDACTED`. The endpoint answers 404 for an unknown scan, a path outside the checkout (through `..`, an absolute path or a link), a file that can't be read, and a file with a finding whose adapter doesn't exist any more, since then nothing says which lines to mask. It answers 422 when `start` is below 1 or past the end of the file, or `end` is before `start`.

The report endpoints (backend/app/api/reports.py) call the report service. A draft calls an LLM and only the worker has the API keys, so the two requests that draft answer 202 with a `report_draft` job, and the client reads the report again until the job has ended. The worker drafts with the first model of the scan's latest triage run, within what is left of that run's budget (docs/database.md).

| Endpoint | Does |
|---|---|
| `GET /findings/{id}/report` | the report of the finding or of its duplicate group, or null, with the latest draft job |
| `POST /reports` with `finding_id` | queues the first draft for an approved finding, which for a group covers every approved member. Answers 200 with `report_id`, and queues nothing, when there is a report already. |
| `GET /reports/{id}` | the report: its current text, every version, the Markdown, the files it was exported as in `exports`, and in `refusals` why it can't be exported now in Markdown |
| `PATCH /reports/{id}` with `editor`, `version` and the changed parts | saves a new version |
| `POST /reports/{id}/redraft` with `{}` | queues a new draft |
| `POST /reports/{id}/approve` with `approver` and `version` | approves that version, which has to be the latest |
| `POST /reports/{id}/export` with `exported_by` and an optional `format` | writes the file of that format to `./exports` and returns its text. `format` is `markdown` (the default), `hackerone` or `bugcrowd`, and a report is exported once per format. |
| `GET /reports/{id}/exports/{format}` | the file that an export wrote, to save it. 404 when the report wasn't exported in that format. |

An unknown finding or report is 404. A missing approval, a format the report was exported in already and a `version` that is no longer the latest are 409, and a text that is not a complete report or a `format` that doesn't exist is 422, each with the reason in `detail`. Asking again while a draft is queued or running returns that job. A draft that fails, for example at the budget, ends its job as `failed` with the reason in `error`, and the approval of the finding stays. The endpoints that change data need a JSON body from the review web app's origin, like reviews and edits (docs/finding-states.md).

The report preview (frontend/src/ReportPreview.jsx, `#/findings/{id}/report`) uses these endpoints as they are listed. It shows Draft the report only for an approved finding, reads the report again every 3 seconds while its `draft_job` is queued or running, and shows the job's `error` when it failed. Edit text, Draft again and Approve text send the `version` on screen. Export sends the chosen `format`. It is offered when the report wasn't exported in that format yet and `refusals` has nothing but that a file was already written, and the export check lists, as the API words them, every refusal its first two lines don't already show, such as a location that is no longer in an approved finding.

The PoC endpoints (backend/app/api/poc.py) work on a report's PoC guide and its sandbox check (docs/poc.md). A guide from the model and a check are jobs that the worker runs, `poc_guide` and `poc_check`, so those two requests answer 202 with the job, and asking again while one is queued or running returns it.

| Endpoint | Does |
|---|---|
| `GET /reports/{id}/poc` | the current guide, every version, every check with its log and image IDs, the local copy of the target it runs against or in `target_problem` why there is none, `status` (the latest check of the current version), and the latest guide and check jobs |
| `POST /reports/{id}/poc` with `{}` | queues a new version of the guide from the model. 409 when no local copy runs the report's code. |
| `PATCH /reports/{id}/poc` with `editor`, `version`, `steps` and `poc` | saves a guide written by hand as the next version. `version` is the one it changes, 0 for a first guide. 422 for a PoC that breaks the rules of docs/poc.md, such as a full URL. |
| `POST /reports/{id}/poc/approve` with `approver` and `version` | approves that version, which has to be the latest |
| `POST /reports/{id}/poc/check` with `{}` | queues a sandbox run of the approved guide. 409 when there is no guide or the latest version isn't approved. |

A row of the review queue and the finding detail carry `poc_status`: `verified`, `not_verified` or `error` from the latest check of the latest guide of the finding's report, from the view `poc_status` (docs/database.md), and null before such a check. The report preview's Proof of concept panel (frontend/src/PocPanel.jsx) reads `GET /reports/{id}/poc` again every 3 seconds while a guide or check job is queued or running.

The finding detail lists the reviewer's edits in `edits`, every row of `finding_edits` for the finding, newest first, with the fields of `latest_edit`, so the screen can show the edit history. The AI's verdict stays in `verdict`.

A row of the review queue, `GET /scans/{id}/findings`, that belongs to a duplicate group carries `group_size`, the number of findings in the group, itself included, and `group_states`, the number of those members in each state. Both count the whole group whatever the filters, the same members as `group` in the finding detail, so a collapsed group row can show "1 of 2 approved" without more requests. Hidden findings are never grouped, so every member is in the queue. Both are null for a finding without a group. The list query counts them for the whole page at once.

`GET /scans/{id}/findings.md` takes the filters of the review queue and writes every finding that matches into one Markdown file (backend/app/reports/findings.py), such as `verdict=true_positive` for the true positives of a scan. The queue's Download button asks for it with the filters on screen. The file starts with the scan, the filters and a table of the findings, and then has a section per finding, in the queue's order, with what the finding detail shows: the severity and vector, the verdict with the reviewer's changes, the state, the rule, the analyzer's message, the code window, the reasoning and the lines it cites, the reason for each CVSS metric, the data flow, the duplicates and the history. The verdict filter goes by the reviewer's edit where there is one. The analyzer's own JSON (`raw`) isn't in the file. Lines that an adapter masks read `REDACTED`, and a message, snippet or step on such a line is left out, because another analyzer can quote the secret there. The findings that an earlier review decided are counted at the top and left out, unless `include_hidden` is set. The details are read for 200 findings at a time and sent as they are written, so a scan with ten thousand findings doesn't fill the memory. A finding decided or edited while the file is being written can show its new state.

With accounts (docs/database.md, Accounts), every endpoint works for the account of the person whom the login proxy names in the request. It lists only what is theirs, and answers 404 for the ID of something that isn't. A request that names nobody gets a 401. That includes `python -m app.cli`, which sends only the API token, so the command line works on a Sieve without accounts.

The web app's scan page lists the repositories from `GET /scope`, each with its URL normalized as the scope check compares it, which `POST /scans` takes as `repo_url`, and the reason it may be scanned. A link pasted there goes to `POST /scope` when the scan starts. The scope file is read again on every request, as `POST /scans` reads it, so the list is what a scan request is checked against, and a file that can't be loaded answers 500 with the problem, as `POST /scans` does. The scan's progress page reads `GET /scans/{id}` every 2 seconds while the scan is queued or running or its triage run is running. A finding counts as triaged once it has left `new` and `grouped` (docs/finding-states.md), so the share triaged comes from `state_counts`. The worker records the triage run as the scan job ends, so the page also reads a scan that ended with findings and no run for 30 seconds more before it says that no run was queued.

The scan page also lists the analyzers from `GET /plugins` that are turned on, each with its name, the version of its analyzer and the languages it reads (`*` for every file). Every analyzer starts ticked, and a scan with every one ticked sends no `plugins`, so it runs every plug-in for the languages of the checkout, as a scan from the CLI does. Otherwise `POST /scans` takes the ticked names in `plugins`. The API refuses an empty list, or a name that no plug-in has or whose plug-in is turned off, and any scan while every plug-in is off, with 422 before anything is stored, and stores each name once, in the order given, in `scans.plugins`. The worker runs the chosen plug-ins that read a language of the checkout. When none does, as with only SpotBugs on PyGoat, the scan fails with an error naming the plug-ins and the languages, and no container starts. A manifest that can't be loaded makes both endpoints answer 500, as a scope file that can't be loaded does.
