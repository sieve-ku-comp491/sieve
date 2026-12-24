"""One Markdown file with findings of a scan, each with everything that the finding detail shows
(docs/interfaces.md, Review screen API).

The rows and the findings come from FindingsReader. The code comes from ScanCode, which masks the
secrets of the scan, so the file holds none that the web app hides.
"""

import re
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Protocol
from uuid import UUID

from app.store.queries import FindingFilter

# A minified file is one line. More of a line than this says nothing about the finding.
MAX_LINE = 500
MAX_TITLE = 120
MAX_FILE_NAME = 120
V4_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
DECISIONS = {"approve": "approved", "reject": "rejected"}
CODE_SPAN = re.compile(r"(`+)(?!`).+?(?<!`)\1(?!`)", re.DOTALL)
# What Markdown would take out of a text or turn into something else: a tag, emphasis, an image.
MARKUP = re.compile(r"[<*]|__|!\[")
HIDDEN_MESSAGE = "Not shown, because it can quote a masked line."


class Code(Protocol):
    def window(self, finding: dict) -> dict | None:
        """The code window of the finding detail, or None when the file can't be read."""

    def hides(self, file: str, start: int, end: int) -> bool:
        """Whether one of these lines is masked."""


def file_name(scan: dict, filters: FindingFilter) -> str:
    """Such as pygoat-2aa4cc1-true-positive-findings.md."""
    chosen = [value for _, values in _chosen(filters) for value in values]
    parts = [_repository(scan).split("/")[-1], (scan["commit_sha"] or "")[:7], *chosen]
    parts += ["search"] if filters.search else []
    slugs = [re.sub(r"[^a-z0-9]+", "-", part.lower()).strip("-") for part in parts]
    return "-".join([*filter(None, slugs)])[:MAX_FILE_NAME].strip("-") + "-findings.md"


def render_head(scan: dict, filters: FindingFilter, rows: list[dict], written: datetime) -> str:
    """The scan, the filters and a table of the findings. render_finding writes each of them."""
    triage = scan["triage_run"]
    models = [triage["model"], triage["second_model"]] if triage else []
    hidden = 0 if filters.include_hidden else scan["hidden_count"]
    facts = [
        ("Repository", _line(scan["repo_url"])),
        ("Commit", _line(scan["commit_sha"] or scan["requested_ref"] or "unknown")),
        ("Scanned", _when(scan["created_at"])),
        ("Analyzers", ", ".join(f"{run['plugin']} {run['tool_version']}" for run in scan["runs"])),
        ("Triaged by", ", then ".join(filter(None, models)) or "nothing yet"),
        ("Filters", _filters(filters)),
        ("Findings", f"{len(rows)} of {scan['finding_count'] - hidden}"),
        ("Written", _when(written)),
    ]
    lines = [f"# Findings in {_repository(scan)}", "", *_facts(facts), ""]
    if hidden:
        lines += [
            f"{hidden} more {'is' if hidden == 1 else 'are'} left out, because the decision of an "
            "earlier review applies.",
            "",
        ]
    if rows:
        lines += [
            "In the code, a > marks the flagged lines, and a line that reads REDACTED held a "
            "secret that Gitleaks found.",
            "",
            "## Overview",
            "",
            "| # | Severity | Verdict | State | Rule | Location |",
            "|--:|---|---|---|---|---|",
            *(_row(number, row) for number, row in enumerate(rows, 1)),
            "",
        ]
    return "\n".join(lines)


def render_finding(number: int, finding: dict, code: Code, numbers: dict[UUID, int]) -> str:
    """One finding as FindingsReader.get_findings gives it. numbers has the number of every
    finding in the file."""
    file, start, end = finding["file"], finding["start_line"], finding["end_line"]
    secret = finding["tool"] != "gitleaks" and code.hides(file, start, end)
    lines = [
        f"## {number}. {_title(finding, secret)}",
        "",
        *_facts(_finding_facts(finding)),
        "",
    ]
    verdict = finding["verdict"]
    if verdict and verdict["injection_suspected"]:
        places = ", ".join(_place(entry, file) for entry in verdict["injection_lines"])
        lines += [
            "Read the code before you trust the verdict: something in it reads like an instruction "
            f"to an AI{f', at {places}' if places else ''}.",
            "",
        ]
    lines += ["### Analyzer", "", *_quote(HIDDEN_MESSAGE if secret else finding["message"]), ""]
    description = finding["rule_description"]
    if description and description != finding["message"]:
        lines += ["About the rule:", "", *_quote(description), ""]
    lines += [*_code(finding, code, secret), *_reasoning(finding), *_score(finding)]
    lines += _places("### Data flow", finding["data_flow"], code, numbered=True)
    lines += _places("### Related places", finding["related_locations"], code)
    lines += [*_duplicates(finding, numbers), *_history(finding)]
    return "\n".join(lines)


def _chosen(filters: FindingFilter) -> list[tuple[str, list[str]]]:
    return [
        ("verdict", filters.verdicts),
        ("severity", filters.severities),
        ("state", filters.states),
        ("tool", filters.tools),
        ("tool severity", filters.tool_severities),
    ]


def _filters(filters: FindingFilter) -> str:
    chosen = [
        f"{name} {' or '.join(_line(value.replace('_', ' ')) for value in values)}"
        for name, values in _chosen(filters)
        if values
    ]
    if filters.search:
        chosen.append(f"file or rule {_span(filters.search)}")
    return ", ".join(chosen) or "none"


def _repository(scan: dict) -> str:
    """owner/repository, or the last part of an address that has no owner."""
    path = re.sub(r"^\w+://[^/]*/|\.git$", "", scan["repo_url"].rstrip("/"))
    return _line("/".join(path.split("/")[-2:]))


def _row(number: int, row: dict) -> str:
    cells = [
        str(number),
        _severity(row["severity"], row["score"]) or f"tool: {row['tool_severity']}",
        _words(row["verdict"]) or "not triaged",
        row["state"],
        _span(row["rule_id"]),
        _span(f"{row['file']}:{_range(row['start_line'], row['end_line'])}"),
    ]
    # A table takes a bar as the end of the cell, in a code span too.
    return "| " + " | ".join(cell.replace("|", "\\|") for cell in cells) + " |"


def _finding_facts(finding: dict) -> list[tuple[str, str]]:
    verdict, edit = finding["verdict"], finding["latest_edit"]
    said = severity = "not triaged"
    vector = None
    if verdict:
        said, severity = _words(verdict["verdict"]), _level(verdict)
        vector = verdict["cvss_v4_vector"]
    if edit:
        changed = f"changed by {_line(edit['editor'])} from the model's"
        if edit["verdict"] and edit["verdict"] != verdict["verdict"]:
            said = f"{_words(edit['verdict'])}, {changed} {said}"
        if edit["cvss_v4_vector"]:
            severity = f"{_level(edit)}, {changed} {severity}"
            vector = edit["cvss_v4_vector"]
    confidence = finding["tool_confidence"]
    facts = [
        ("Severity", severity),
        ("CVSS 4.0 vector", vector),
        ("Verdict", said),
        ("State", finding["state"]),
        ("Location", _where(finding["file"], finding["start_line"], finding["end_line"])),
        ("Weakness", ", ".join(finding["cwe"])),
        ("Rule", f"{_span(finding['rule_id'])} of {finding['tool']} {finding['tool_version']}"),
        ("About the rule", _web(finding["rule_help_uri"])),
        (
            "Tool severity",
            finding["tool_severity"] + (f", confidence {confidence}" if confidence else ""),
        ),
        ("PoC", _words(finding["poc_status"])),
        ("Fingerprint", finding["fingerprint"]),
        ("Finding ID", str(finding["id"])),
    ]
    return [(name, value) for name, value in facts if value]


def _title(finding: dict, secret: bool) -> str:
    """The heading that the finding detail shows. secret leaves the analyzer's message out."""
    texts = [finding["rule_description"], None if secret else finding["message"]]
    for text in texts:
        sentence = _line(re.split(r"\.\s|\.$|\n", (text or "").strip())[0])
        if sentence:
            if len(sentence) > MAX_TITLE:
                sentence = sentence[: MAX_TITLE - 1].rsplit(" ", 1)[0].rstrip(" :;,.-") + "…"
            return _plain(sentence[0].upper() + sentence[1:])
    return _span(finding["rule_id"])


def _code(finding: dict, code: Code, secret: bool) -> list[str]:
    """The code window with its line numbers and a mark on the flagged lines, or the analyzer's
    snippet without a checkout to read."""
    window = code.window(finding)
    if window is not None:
        width = len(str(window["end_line"]))
        flagged = range(finding["start_line"], finding["end_line"] + 1)
        text = [
            f"{'>' if number in flagged else ' '} {number:>{width}} | {_cut(line)}".rstrip()
            for number, line in enumerate(window["lines"], window["start_line"])
        ]
        return ["### Code", "", *_fenced(text), ""]
    if finding["snippet"] and not secret:
        text = [_cut(line) for line in finding["snippet"].splitlines()]
        return ["### Code", "", *_fenced(text), ""]
    return []


def _reasoning(finding: dict) -> list[str]:
    verdict, edit = finding["verdict"], finding["latest_edit"]
    if verdict is None:
        return []
    lines = ["### Reasoning", ""]
    if edit and edit["reasoning"] and edit["reasoning"] != verdict["reasoning"]:
        lines += [f"By {_line(edit['editor'])}:", "", *_quote(edit["reasoning"]), ""]
        lines += ["By the model:", ""]
    lines += [*_quote(verdict["reasoning"]), ""]
    if verdict["cited_lines"]:
        places = (_place(entry, finding["file"]) for entry in verdict["cited_lines"])
        lines += [f"The model cites {', '.join(places)}.", ""]
    return lines


def _score(finding: dict) -> list[str]:
    verdict, edit = finding["verdict"], finding["latest_edit"]
    if verdict is None:
        return []
    lines = ["### Score", ""]
    if edit and edit["cvss_v4_vector"]:
        lines += [
            f"The model's vector was {verdict['cvss_v4_vector']} ({verdict['cvss_v4_score']:.1f}), "
            "and these are its reasons for that one.",
            "",
        ]
    values = dict(part.split(":", 1) for part in verdict["cvss_v4_vector"].split("/")[1:])
    reasons = verdict["cvss_v4_justifications"]
    lines += [
        f"- {metric}:{values.get(metric, '-')} {_plain(_line(reasons.get(metric, '')))}".rstrip()
        for metric in V4_METRICS
    ]
    if verdict["cvss_v31_vector"]:
        level = _severity(verdict["cvss_v31_level"], verdict["cvss_v31_score"])
        lines += ["", f"CVSS 3.1: {level} ({verdict['cvss_v31_vector']})"]
    return [*lines, ""]


def _places(heading: str, places: list[dict], code: Code, numbered: bool = False) -> list[str]:
    if not places:
        return []
    lines = [heading, ""]
    for position, place in enumerate(places, 1):
        file, start, end = place["file"], place["start_line"], place["end_line"]
        said = "" if code.hides(file, start, end) else _line(_cut(place["message"] or ""))
        mark = f"{position}." if numbered else "-"
        lines.append(f"{mark} {_where(file, start, end)}{f': {_span(said)}' if said else ''}")
    return [*lines, ""]


def _duplicates(finding: dict, numbers: dict[UUID, int]) -> list[str]:
    group = finding["group"]
    if group is None:
        return []
    lines = ["### Duplicates", "", "Reports the same issue as:", ""]
    for member in group["members"]:
        if member["id"] == finding["id"]:
            continue
        number = numbers.get(member["id"])
        lines.append(
            f"- {_span(member['rule_id'])} of {member['tool']}, "
            f"{_where(member['file'], member['start_line'], member['end_line'])}, "
            f"{member['state']}, {f'number {number} here' if number else 'not in this file'}"
        )
    return [*lines, "", "Why they are grouped:", "", *_quote(group["reason"]), ""]


def _history(finding: dict) -> list[str]:
    """What happened to the finding, oldest first."""
    verdict, carried = finding["verdict"], finding["carried_review"]
    events = [(finding["created_at"], f"found by {finding['tool']}", None)]
    if verdict:
        calls = f"{verdict['call_count']} call{'' if verdict['call_count'] == 1 else 's'}"
        by = f"triaged by {_line(verdict['model_version'])}, {calls}, ${verdict['cost_usd']:.3f}"
        events.append((verdict["created_at"], by, None))
    for edit in finding["edits"]:
        events.append((edit["created_at"], f"edited by {_line(edit['editor'])}", edit["note"]))
    for review in finding["reviews"]:
        by = f"{DECISIONS[review['decision']]} by {_line(review['reviewer'])}"
        events.append((review["created_at"], by, review["comment"]))
    if carried:
        applies = "which applies here too" if finding["hidden"] else "only a suggestion here"
        by = f"{DECISIONS[carried['decision']]} by {_line(carried['reviewer'])}"
        said = f"{by} in an earlier scan, {applies}"
        events.append((carried["created_at"], said, carried["comment"]))
    events.sort(key=lambda event: event[0])
    lines = [
        f"- {_when(at)}: {what}{f' ({_plain(_line(note))})' if note else ''}"
        for at, what, note in events
    ]
    return ["### History", "", *lines, ""]


def _facts(facts: Iterable[tuple[str, str]]) -> list[str]:
    return [f"- {name}: {value}" for name, value in facts]


def _severity(level: str | None, score: float | None) -> str:
    return f"{level.capitalize()} {score:.1f}" if level and score is not None else ""


def _level(scored: dict) -> str:
    """The CVSS v4.0 level and score of a verdict or an edit."""
    return _severity(scored["cvss_v4_level"], scored["cvss_v4_score"])


def _words(value: str | None) -> str:
    return (value or "").replace("_", " ")


def _when(at: datetime) -> str:
    at = at.astimezone(UTC)
    return f"{at.day} {at:%b %Y, %H:%M} UTC"


def _range(start: int, end: int) -> str:
    return str(start) if start == end else f"{start}-{end}"


def _where(file: str, start: int, end: int) -> str:
    lines = f"line {start}" if start == end else f"lines {start} to {end}"
    return f"{_span(file)}, {lines}"


def _place(entry: dict, file: str) -> str:
    """Lines that the model named, with their file when it is another one."""
    start = entry["start_line"]
    end = entry.get("end_line") or start
    if entry.get("file", file) != file:
        return _where(entry["file"], start, end)
    return f"line {start}" if start == end else f"lines {start} to {end}"


def _web(url: str | None) -> str:
    """The analyzer's link, only when it is one to a web page."""
    return url if url and re.fullmatch(r"https?://[^\s<>]+", url) else ""


def _line(text: str) -> str:
    return " ".join(text.split())


def _cut(line: str) -> str:
    return line if len(line) <= MAX_LINE else f"{line[:MAX_LINE]}… [cut]"


def _plain(text: str) -> str:
    """A text that shows as it is: its code spans stay, and other markup loses its meaning."""
    escaped, end = [], 0
    for span in CODE_SPAN.finditer(text):
        escaped += [_escape(text[end : span.start()]), span.group()]
        end = span.end()
    return "".join([*escaped, _escape(text[end:])])


def _escape(text: str) -> str:
    return MARKUP.sub(lambda found: "".join(f"\\{char}" for char in found.group()), text)


def _quote(text: str) -> list[str]:
    """A text from outside as a quote, so nothing in it can start a section of the file."""
    return [f"> {line}".rstrip() for line in _plain(text.strip()).splitlines()]


def _longest_run(text: str) -> int:
    return max((len(run) for run in re.findall(r"`+", text)), default=0)


def _span(text: str) -> str:
    """A file or a rule as a code span, so that the underscores of __init__.py stay."""
    text = _line(text)
    ticks = "`" * (_longest_run(text) + 1)
    space = " " if "`" in text else ""
    return f"{ticks}{space}{text}{space}{ticks}"


def _fenced(lines: list[str]) -> list[str]:
    fence = "`" * max(3, _longest_run("\n".join(lines)) + 1)
    return [f"{fence}text", *lines, fence]
