"""A second set of CVEs for the severity check, from GitHub's reviewed advisories for Maven
packages (requirement F4, test 4, docs/evaluation.md, A second set of CVEs).

The CVEs of CWE-Bench-Java were all used while the score step was changed, so the effect of a
change can only be measured on CVEs that no run has seen. The rule that picks them was fixed
before any model saw them:

- An advisory counts when it is reviewed, not withdrawn, and has a CVE ID that is not in
  CWE-Bench-Java and not one of the recent CVEs, and exactly one of its CWEs is one of the four of
  the severity check. A CVE that the NVD published on RECENT_FROM or later belongs to the recent
  CVEs (docs/evaluation.md, Recent CVEs): GitHub's date of the NVD's publication decides, and the
  NVD record's own date when GitHub has none.
- Within each CWE, the advisories are taken in the order of the SHA-256 of SALT and the CVE ID,
  until the CWE has as many CVEs as CWE-Bench-Java has CVEs that can be scored (QUOTA), or there
  are no more.
- A CVE is taken when one of its GitHub commit references, those in the project's own repository
  first and otherwise in the advisory's order, changes at most MAX_JAVA_FILES Java files outside
  test folders, and at least one method of those files that the commit's parent has. For a merge,
  the parent is the first one, which GitHub's diff of the commit is against. The parent is the
  vulnerable commit, and the changed methods, with their lines in it, are the locations. The
  repository must be at most MAX_REPO_KB on GitHub, so that its checkout fits on a laptop's disk.
- The NVD must have a CVSS 3.x or 4.0 vector for it, picked as for CWE-Bench-Java
  (nvd.pick_cvss).

A method changes when the fix changes or removes one of its lines, or adds lines between two of
its lines. A method that only the fix has is left out, as `severity` leaves it out.

The recent CVEs (docs/evaluation.md, Recent CVEs) are picked by the same rule turned around,
with `recent=True`: the NVD published the CVE on RECENT_FROM or later, so neither model of the
evaluation can have seen its record or its score in training. Its fix can be older than the
record, so the log gives the day of the earliest fix commit that the advisory names, and the
evaluation says for which CVEs a model can have seen the fix. Every such CVE is needed, so
there is no quota, and a
CWE related to one of the four (app.cwe.RELATED_CWES), such as CWE-23 for CWE-22, counts too:
the advisory's CWEs must belong to exactly one of the four, and the CVE keeps the CWE of the
check when it has it, and its related CWE otherwise. Only advisories that GitHub published
since RECENT_SEARCH_FROM are read for them.

The answers of GitHub and the NVD are kept in a cache folder, so the command can run again
without the network and make the same lists: GitHub's advisories change every day.
"""

import csv
import difflib
import hashlib
import http.client
import json
import re
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from app.checkout import CheckoutReader
from app.context.functions import TreeSitterFunctionLookup
from app.cwe import RELATED_CWES
from app.eval import nvd
from app.eval.cve_severity import is_test
from app.eval.expected import Expected, write_csv

DATASET = "github-advisories"
OUT_DIR = Path(__file__).with_name("data") / "advisory-cves"
RECENT_DATASET = "recent-cves"
RECENT_OUT_DIR = Path(__file__).with_name("data") / "recent-cves"
# The CVEs of CWE-Bench-Java that `severity` can score, by CWE (docs/evaluation.md).
QUOTA = {"CWE-22": 49, "CWE-79": 29, "CWE-94": 19, "CWE-78": 13}
# Each CWE of the check and the CWEs related to it, which count for the recent CVEs.
RELATED = {
    cwe: sorted(
        next((group for group in RELATED_CWES if cwe in group), {cwe}), key=lambda c: int(c[4:])
    )
    for cwe in QUOTA
}
SALT = "sieve-severity-fresh:"
RECENT_FROM = "2026-10-18"
RECENT = {"CVE-2026-63436", "CVE-2026-63499"}
# GitHub publishes an advisory within days of the CVE, so the recent CVEs are among the
# advisories it published since this day, and the NVD's own date then decides.
RECENT_SEARCH_FROM = "2026-09-01"
MAX_JAVA_FILES = 30
MAX_REPO_KB = 3_000_000
API_URL = "https://api.github.com"
# A commit URL may go on after the commit, as in ".patch" or "#diff-...".
COMMIT = re.compile(r"^https://github\.com/([^/]+)/([^/]+)/(?:pull/\d+/)?commits?/([0-9a-f]{7,40})")
NEXT = re.compile(r'<([^>]+)>;\s*rel="next"')


class GitHubError(RuntimeError):
    """GitHub didn't answer, or answered with an error other than not found."""


class Cache:
    """Answers kept as JSON files, one for each key."""

    def __init__(self, folder: Path):
        self.folder = folder

    def get(self, kind: str, key: str, fetch: Callable[[], object]) -> object:
        name = hashlib.sha256(key.encode()).hexdigest() if kind == "github" else key
        path = self.folder / kind / f"{name}.json"
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
        value = fetch()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value), encoding="utf-8")
        return value


class GitHub:
    """GitHub's REST API, with a token so that the limit is 5,000 requests an hour."""

    def __init__(self, token: str, cache: Cache):
        self._token = token
        self._cache = cache

    def advisories(self, cwe: str, published_from: str | None = None) -> list[dict]:
        """Every reviewed advisory for Maven packages with the CWE, as GitHub has them now, or
        as the cache has them from the first run. With published_from, only those that GitHub
        published on that day or later."""

        def fetch() -> list[dict]:
            number = cwe.removeprefix("CWE-")
            url = f"{API_URL}/advisories?ecosystem=maven&cwes={number}&type=reviewed&per_page=100"
            if published_from:
                url += f"&published=%3E%3D{published_from}"
            found: list[dict] = []
            while url:
                body, headers = self._get(url, "application/vnd.github+json")
                found += json.loads(body)
                match = NEXT.search(headers.get("Link", ""))
                url = match.group(1) if match else ""
            return found

        name = cwe.lower() + (f"-from-{published_from}" if published_from else "")
        return self._cache.get("advisories", name, fetch)

    def api(self, endpoint: str) -> dict | None:
        """The answer to an API endpoint such as repos/owner/name, or None when there is none."""
        return self._cache.get("github", f"api:{endpoint}", lambda: self._json(endpoint))

    def file(self, owner: str, repo: str, path: str, ref: str) -> str | None:
        """A file's text at a commit, or None when the commit has no such file."""
        endpoint = f"repos/{owner}/{repo}/contents/{urllib.parse.quote(path, safe='/')}?ref={ref}"

        def fetch() -> dict | None:
            try:
                body, _ = self._get(f"{API_URL}/{endpoint}", "application/vnd.github.raw")
            except _NotFound:
                return None
            return {"text": body.decode("utf-8", errors="replace")}

        answer = self._cache.get("github", f"raw:{endpoint}", fetch)
        return answer["text"] if answer else None

    def _json(self, endpoint: str) -> dict | None:
        try:
            body, _ = self._get(f"{API_URL}/{endpoint}", "application/vnd.github+json")
        except _NotFound:
            return None
        return json.loads(body)

    def _get(self, url: str, accept: str) -> tuple[bytes, dict]:
        headers = {
            "Accept": accept,
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "sieve-eval",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        request = urllib.request.Request(url, headers=headers)
        for attempt in range(4):
            try:
                with urllib.request.urlopen(request, timeout=60) as response:
                    return response.read(), dict(response.headers)
            except urllib.error.HTTPError as error:
                # 404 is a missing thing, and 409 and 422 are a commit or file that GitHub
                # can't show, such as an empty repository. 403 and 429 are its rate limits.
                if error.code in {404, 409, 422}:
                    raise _NotFound from None
                if error.code not in {403, 429, 500, 502, 503} or attempt == 3:
                    raise GitHubError(f"{url}: HTTP {error.code}") from None
                time.sleep(30 * (attempt + 1))
            except (OSError, http.client.HTTPException) as error:
                if attempt == 3:
                    raise GitHubError(f"{url}: {error}") from None
                time.sleep(10)
        raise GitHubError(f"{url}: no answer")


class _NotFound(Exception):
    pass


@dataclass(frozen=True)
class Candidate:
    cve_id: str
    cwe: str
    advisory: dict


def candidates(
    advisories: Iterable[dict],
    bench: set[str],
    log: Callable[[str, str, str], None],
    recent: bool = False,
) -> dict[str, list[Candidate]]:
    """The advisories that count, by CWE of the check, each CWE's in the order they are taken
    in. With recent, the related CWEs count too, a candidate keeps its own CWE, and the date
    is left to the NVD's record."""
    by_cwe: dict[str, list[Candidate]] = {cwe: [] for cwe in QUOTA}
    counted = {member: cwe for cwe in QUOTA for member in (RELATED[cwe] if recent else [cwe])}
    seen = set()
    for advisory in advisories:
        cve = advisory.get("cve_id")
        if not cve or cve in seen:
            continue
        seen.add(cve)
        cwes = {entry["cwe_id"] for entry in advisory.get("cwes") or []} & set(counted)
        checks = {counted[cwe] for cwe in cwes}
        reason = None
        if advisory.get("withdrawn_at"):
            reason = "withdrawn"
        elif cve in bench:
            reason = "in CWE-Bench-Java"
        elif not recent and (
            cve in RECENT or (advisory.get("nvd_published_at") or "") >= RECENT_FROM
        ):
            reason = "a recent CVE"
        elif len(checks) != 1:
            reason = f"CWEs of the check: {sorted(cwes)}"
        if reason:
            log(cve, "skip", reason)
            continue
        # CWE-22 with the related CWE-23 is one weakness of the check, under its own CWE.
        (check,) = checks
        cwe = check if check in cwes else min(cwes, key=lambda c: int(c[4:]))
        by_cwe[check].append(Candidate(cve, cwe, advisory))
    for found in by_cwe.values():
        found.sort(key=lambda c: hashlib.sha256((SALT + c.cve_id).encode()).hexdigest())
    return by_cwe


def commits(advisory: dict) -> list[tuple[str, str, str]]:
    """The (owner, repository, commit) of each GitHub commit reference, those in the project's own
    repository first, and otherwise in the advisory's order."""
    found: list[tuple[str, str, str]] = []
    for url in advisory.get("references") or []:
        match = COMMIT.match(url)
        if match and match.groups() not in found:
            found.append(match.groups())
    home = (advisory.get("source_code_location") or "").rstrip("/").lower()
    return sorted(found, key=lambda c: f"https://github.com/{c[0]}/{c[1]}".lower() != home)


@dataclass(frozen=True)
class Changed:
    """The methods a fix commit changed, in its parent, the vulnerable commit."""

    parent: str
    methods: list[tuple[str, int, int, str]]


def first_fix(github: GitHub, advisory: dict) -> str:
    """The day of the earliest commit among the advisory's GitHub commit references, or an empty
    string when GitHub has none of them."""
    days = []
    for owner, repo, sha in commits(advisory):
        info = github.api(f"repos/{owner}/{repo}/commits/{sha}")
        if info:
            days.append(info["commit"]["committer"]["date"][:10])
    return min(days, default="")


def changed_methods(github: GitHub, owner: str, repo: str, sha: str) -> Changed | str:
    """The methods that the commit changed, or why it has none that count."""
    info = github.api(f"repos/{owner}/{repo}/commits/{sha}")
    if info is None:
        return "commit not found"
    if not info.get("parents"):
        return "a commit without a parent"
    parent = info["parents"][0]["sha"]
    files = [
        entry
        for entry in info.get("files", [])
        if entry["filename"].endswith(".java")
        and not is_test(entry["filename"])
        and entry["status"] in {"modified", "renamed", "changed"}
    ]
    if len(files) > MAX_JAVA_FILES:
        return f"{len(files)} Java files changed"
    methods = []
    for entry in files:
        new_path = entry["filename"]
        old_path = entry.get("previous_filename") or new_path
        old = github.file(owner, repo, old_path, parent)
        new = github.file(owner, repo, new_path, info["sha"])
        if old is None or new is None:
            continue
        methods += [(old_path, *span) for span in _changed_spans(old_path, old, new)]
    if not methods:
        return "no changed method outside tests that the parent has"
    return Changed(parent, methods)


def _changed_spans(path: str, old: str, new: str) -> list[tuple[int, int, str]]:
    with tempfile.TemporaryDirectory() as folder:
        target = Path(folder) / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(old, encoding="utf-8")
        lookup = TreeSitterFunctionLookup(CheckoutReader(Path(folder)))
        spans = set()
        matcher = difflib.SequenceMatcher(None, old.splitlines(), new.splitlines(), autojunk=False)
        for tag, i1, i2, _j1, _j2 in matcher.get_opcodes():
            if tag == "equal":
                continue
            if tag == "insert":
                # Lines added between old lines i1 and i1 + 1 change the method that has both.
                before = lookup.enclosing_function(path, i1) if i1 else None
                if before is not None and before == lookup.enclosing_function(path, i1 + 1):
                    spans.add(before)
                continue
            for line in range(i1 + 1, i2 + 1):
                span = lookup.enclosing_function(path, line)
                if span is not None:
                    spans.add(span)
    return [
        (span.start_line, span.end_line, span.name.rsplit(".", 1)[-1])
        for span in sorted(spans, key=lambda span: (span.start_line, span.end_line))
    ]


@dataclass
class Selection:
    cves: list[nvd.CveRow]
    locations: list[Expected]
    log: list[tuple[str, str, str]]


def select(
    github: GitHub,
    lookup: Callable[[str], dict | None],
    bench: set[str],
    checked_on: Callable[[str], str] = lambda cve: date.today().isoformat(),
    recent: bool = False,
) -> Selection:
    """The CVEs the rule takes, or with recent, the recent CVEs. lookup gives a CVE's NVD
    record, or None when the NVD has none, and checked_on the day it was read."""
    log: list[tuple[str, str, str]] = []
    if recent:
        advisories = [
            advisory
            for cwe in QUOTA
            for related in RELATED[cwe]
            for advisory in github.advisories(related, RECENT_SEARCH_FROM)
        ]
    else:
        advisories = [advisory for cwe in QUOTA for advisory in github.advisories(cwe)]
    dataset = RECENT_DATASET if recent else DATASET
    chosen_cves, locations = [], []
    found_by_cwe = candidates(advisories, bench, lambda *line: log.append(line), recent)
    for main, found in found_by_cwe.items():
        taken = 0
        for candidate in found:
            if not recent and taken == QUOTA[main]:
                break
            cve, cwe = candidate.cve_id, candidate.cwe
            chosen, reasons = None, []
            for owner, repo, sha in commits(candidate.advisory):
                meta = github.api(f"repos/{owner}/{repo}")
                if meta is None:
                    reasons.append(f"{owner}/{repo} not found")
                    continue
                if meta.get("size", 0) > MAX_REPO_KB:
                    reasons.append(f"{owner}/{repo} is {meta['size']} KB")
                    continue
                changed = changed_methods(github, owner, repo, sha)
                if isinstance(changed, str):
                    reasons.append(f"{sha[:10]}: {changed}")
                    continue
                chosen = (owner, repo, changed)
                break
            if chosen is None:
                log.append((cve, "skip", "; ".join(reasons) or "no GitHub commit reference"))
                continue
            record = lookup(cve)
            if record is None:
                log.append((cve, "skip", "not in the NVD"))
                continue
            published = record.get("published", "")
            if recent and published < RECENT_FROM:
                log.append((cve, "skip", f"not recent, published in the NVD on {published}"))
                continue
            if not recent and published >= RECENT_FROM:
                log.append((cve, "skip", f"a recent CVE, published in the NVD on {published}"))
                continue
            cvss = nvd.pick_cvss(record)
            if cvss is None:
                log.append((cve, "skip", "no CVSS 3 or 4 vector in the NVD"))
                continue
            owner, repo, changed = chosen
            chosen_cves.append(
                nvd.CveRow(
                    cve_id=cve,
                    cwe=cwe,
                    project=f"{owner}__{repo}_{cve}",
                    repository=f"https://github.com/{owner}/{repo}",
                    vulnerable_commit=changed.parent,
                    cvss_version=cvss.version,
                    cvss_vector=cvss.vector,
                    cvss_score=f"{cvss.score:.1f}",
                    cvss_source=cvss.source,
                    checked_on=checked_on(cve),
                )
            )
            locations += [
                Expected(dataset, cve, cwe, file, start, end, method, changed.parent, True)
                for file, start, end, method in changed.methods
            ]
            taken += 1
            where = f"{cwe} {owner}/{repo}@{changed.parent[:10]}"
            if recent:
                fixed = first_fix(github, candidate.advisory)
                where += f", first fix commit {fixed}, in the NVD {published[:10]}"
            log.append((cve, "take", where))
    return Selection(chosen_cves, locations, log)


def nvd_lookup(cache: Cache, api_key: str | None = None) -> Callable[[str], dict | None]:
    """The NVD record of a CVE from the cache, or from the NVD at its rate limit."""
    delay = nvd.DELAY_WITH_KEY_SECONDS if api_key else nvd.DELAY_SECONDS
    last = [0.0]

    def fetch(cve: str) -> dict:
        wait = delay - (time.monotonic() - last[0])
        if wait > 0:
            time.sleep(wait)
        try:
            record = nvd.lookup(cve, api_key)
        except nvd.NvdError as error:
            if "expected one record, got 0" not in str(error):
                raise
            record = None
        finally:
            last[0] = time.monotonic()
        return {"checked_on": date.today().isoformat(), "record": record}

    return lambda cve: cache.get("nvd", cve, lambda: fetch(cve))["record"]


def checked_on(cache: Cache) -> Callable[[str], str]:
    return lambda cve: cache.get("nvd", cve, lambda: {})["checked_on"]


def write(selection: Selection, out: Path) -> None:
    """cves.csv and locations.csv in the order of the CVE IDs, each CVE's locations in the order
    of its files and lines, and selection.csv with what happened to each advisory."""
    out.mkdir(parents=True, exist_ok=True)
    nvd.write_cves(selection.cves, out / "cves.csv")
    # sorted() keeps the order of a CVE's own locations.
    write_csv(sorted(selection.locations, key=lambda row: row.case_id), out / "locations.csv")
    with (out / "selection.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(["cve_id", "outcome", "reason"])
        writer.writerows(selection.log)
