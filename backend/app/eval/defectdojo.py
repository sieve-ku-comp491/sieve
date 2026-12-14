"""DefectDojo's rule-based deduplication of the labeled scans, the baseline of F3, test 4 (T6.4,
#100). docs/evaluation.md, "Deduplication against DefectDojo", has the setup and the commands.

DefectDojo imports each plug-in's SARIF file of a labeled scan. To join its findings back to the
labels, `tag` copies a SARIF file with the ID of each result's finding in the findings store as
one more tag of the result (properties.tags). DefectDojo's SARIF parser keeps a result's tags only
as the finding's tags, which neither its hash_code nor its unique_id_from_tool reads, so the tags
change nothing in its deduplication. `groups` reads a product's findings back through DefectDojo's
API and puts each duplicate in one group with the finding it duplicates, as the CSV that
`python -m app.eval metrics dedup` reads.

`locate` is for DefectDojo with the hash fields of SARIF set to path, line and CWE. The plug-ins'
SARIF files name a file in a way of each tool's own, such as /src/app.py, file:///src/app.py or a
path from SpotBugs' source folder, and Bandit's lines are sometimes off by one or two
(app.adapters.bandit). `locate` sets each tagged result's path and lines to its finding's in the
export of the scan, the repository-relative path and lines that Sieve's adapters read.
"""

import csv
import json
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

TAG = "sieve-"

RAW = "SELECT id::text, raw FROM findings WHERE run_id = %(run_id)s ORDER BY id"


class DefectDojoError(ValueError):
    """A SARIF file or a DefectDojo finding that can't be joined to the findings store."""


def result_key(result: dict) -> str:
    """A result without its message and snippet texts, which Sieve masks in the stored result of
    a Gitleaks finding, so it can be matched to the result in the SARIF file."""
    copy = json.loads(json.dumps(result))
    copy.pop("message", None)
    for location in copy.get("locations", []):
        location.get("physicalLocation", {}).get("region", {}).pop("snippet", None)
    return json.dumps(copy, sort_keys=True)


def tag_sarif(sarif: dict, findings: list[tuple[str, dict]]) -> int:
    """Adds TAG plus the finding ID to the tags of each result, matched to the finding whose
    stored result is the same apart from its message and snippet. Results that are the same are
    matched in order, which can't change DefectDojo's groups, since it can't tell them apart
    either. Returns the count of results. Raises when a result or a finding is left over."""
    ids: dict[str, list[str]] = {}
    for finding_id, raw in findings:
        ids.setdefault(result_key(raw), []).append(finding_id)
    count = 0
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            matched = ids.get(result_key(result))
            if not matched:
                raise DefectDojoError(f"no finding has the result of rule {result.get('ruleId')}")
            properties = result.setdefault("properties", {})
            properties["tags"] = [*properties.get("tags", []), TAG + matched.pop(0)]
            count += 1
    left = sum(len(rest) for rest in ids.values())
    if left:
        raise DefectDojoError(f"{left} findings have no result in the SARIF file")
    return count


def locate(sarif: dict, findings: dict[str, tuple[str, int, int]]) -> int:
    """Sets the one location of each tagged result to the file, start line and end line that
    findings gives its finding. Returns the count of results."""
    count = 0
    for run in sarif.get("runs", []):
        for result in run.get("results", []):
            tags = [
                tag for tag in result.get("properties", {}).get("tags", []) if tag.startswith(TAG)
            ]
            if len(tags) != 1 or tags[0].removeprefix(TAG) not in findings:
                raise DefectDojoError(
                    f"a result of rule {result.get('ruleId')} has the tags {tags}"
                )
            locations = result.get("locations", [])
            if len(locations) != 1:
                raise DefectDojoError(f"{tags[0]}: {len(locations)} locations, not one")
            file, start, end = findings[tags[0].removeprefix(TAG)]
            physical = locations[0].setdefault("physicalLocation", {})
            physical["artifactLocation"] = {"uri": file}
            region = physical.setdefault("region", {})
            region["startLine"], region["endLine"] = start, end
            count += 1
    return count


def read_raw(conninfo: str, run_id: str) -> list[tuple[str, dict]]:
    """The ID and stored SARIF result of each finding of a plug-in run."""
    import psycopg

    with psycopg.connect(conninfo) as conn:
        return [(row[0], row[1]) for row in conn.execute(RAW, {"run_id": run_id})]


def finding_id(finding: dict) -> str:
    tags = [tag for tag in finding.get("tags", []) if tag.startswith(TAG)]
    if len(tags) != 1:
        raise DefectDojoError(f"DefectDojo finding {finding['id']} has the tags {tags}")
    return tags[0].removeprefix(TAG)


def groups(findings: list[dict]) -> dict[str, str]:
    """Each finding's group by the finding ID of its tag: every duplicate with the finding it
    duplicates, named dd<that finding's DefectDojo ID>, and an empty group for a finding that
    nothing duplicates. A duplicate of a duplicate joins the first one's group. DefectDojo makes
    one finding per location of a result and Sieve one per result, so a tag on two findings is
    refused: their groups couldn't both be kept."""
    by_id = {finding["id"]: finding for finding in findings}

    def original(finding: dict) -> int:
        seen = set()
        while finding["duplicate"] and finding["duplicate_finding"] is not None:
            if finding["id"] in seen or finding["duplicate_finding"] not in by_id:
                raise DefectDojoError(f"finding {finding['id']}: its original isn't in the list")
            seen.add(finding["id"])
            finding = by_id[finding["duplicate_finding"]]
        return finding["id"]

    roots = {finding["id"]: original(finding) for finding in findings}
    size = Counter(roots.values())
    found: dict[str, str] = {}
    for finding in sorted(findings, key=lambda f: f["id"]):
        sieve_id = finding_id(finding)
        if sieve_id in found:
            raise DefectDojoError(
                f"DefectDojo finding {finding['id']} has the tag of an earlier one, {sieve_id}: "
                "a result with several locations?"
            )
        root = roots[finding["id"]]
        found[sieve_id] = f"dd{root}" if size[root] > 1 else ""
    return found


def write_groups(found: dict[str, str], out: Path) -> None:
    with out.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["finding_id", "group"])
        writer.writerows(found.items())


def fetch_findings(url: str, token: str, product: str) -> list[dict]:
    """Every finding of the product with that name, through DefectDojo's API v2."""
    products = _get(url, token, "products/", {"name": product})["results"]
    exact = [found for found in products if found["name"] == product]
    if len(exact) != 1:
        raise DefectDojoError(f"DefectDojo has {len(exact)} products named {product!r}")
    query = {"test__engagement__product": exact[0]["id"], "limit": 500, "offset": 0}
    findings: list[dict] = []
    while True:
        page = _get(url, token, "findings/", query)
        findings.extend(page["results"])
        if not page.get("next"):
            return findings
        query["offset"] += query["limit"]


def _get(url: str, token: str, path: str, query: dict) -> dict:
    address = f"{url.rstrip('/')}/api/v2/{path}?{urllib.parse.urlencode(query)}"
    request = urllib.request.Request(address, headers={"Authorization": f"Token {token}"})
    with urllib.request.urlopen(request, timeout=300) as response:
        return json.load(response)
