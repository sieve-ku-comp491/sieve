"""Report formats: each turns a Report into the text of one exported file.

Markdown is the core format. A platform format, such as HackerOne's, is one more class here, and
needs no change to the report service (requirement N5, test 4; docs/class-diagrams.md).
"""

import re
from typing import Protocol

from app.reports.models import CWE_URL, Location, Report
from app.reports.vrt import VRT_BY_CWE

CWE_ENTRY = re.compile(r"^https://cwe\.mitre\.org/data/definitions/(\d+)\.html$")


class ReportFormat(Protocol):
    name: str
    file_extension: str

    def render(self, report: Report) -> str: ...


class MarkdownFormat:
    """One Markdown file per report, in the layout of docs/interfaces.md."""

    name = "markdown"
    file_extension = ".md"

    def render(self, report: Report) -> str:
        severity = report.severity
        lines = [
            f"# {_line(report.title)}",
            "",
            f"Severity: {severity.level.capitalize()} (CVSS 4.0 score {severity.score:.1f})",
            f"Vector: {severity.vector}",
            *(f"Location: {_where(location)}" for location in report.locations),
            "",
            "## Summary",
            "",
            report.summary.strip(),
            "",
            "## Impact",
            "",
            report.impact.strip(),
            "",
            "## Steps to reproduce",
            "",
            *(
                f"{number}. {_indent(step)}"
                for number, step in enumerate(report.steps_to_reproduce, 1)
            ),
            "",
            *_proof(report, "## Proof of concept"),
            "## Fix",
            "",
            report.fix.strip(),
            "",
            "## References",
            "",
            *(f"- {reference}" for reference in report.references),
        ]
        return "\n".join(lines) + "\n"


class HackerOneFormat:
    """The fields of HackerOne's report form, each under its own heading so it can be pasted
    into the field of the same name: title, asset, weakness, severity, description and impact.

    HackerOne lets the researcher choose the severity with its CVSS calculator, so the
    severity here is the CVSS v4.0 vector and score of the finding, and the rating that
    HackerOne names for that score. The asset is one of the program's, which only the form
    lists, so the affected code is given for choosing it.
    """

    name = "hackerone"
    file_extension = ".hackerone.md"

    def render(self, report: Report) -> str:
        severity = report.severity
        weakness = _weakness(report)
        lines = [
            "## Title",
            "",
            _line(report.title),
            "",
            "## Asset",
            "",
            "Choose the program's asset that contains this code:",
            "",
            *(f"- {_where(location)}" for location in report.locations),
            "",
            "## Weakness",
            "",
            weakness,
            "",
            "## Severity",
            "",
            f"{severity.level.capitalize()}",
            "",
            f"CVSS 4.0 vector: {severity.vector}",
            f"CVSS 4.0 score: {severity.score:.1f}",
            "",
            "## Description",
            "",
            "### Summary",
            "",
            report.summary.strip(),
            "",
            "### Steps To Reproduce",
            "",
            *(
                f"{number}. {_indent(step)}"
                for number, step in enumerate(report.steps_to_reproduce, 1)
            ),
            "",
            *_proof(report, "#### Proof of concept"),
            "### Suggested fix",
            "",
            report.fix.strip(),
            "",
            "### Supporting Material/References",
            "",
            *(f"- {reference}" for reference in report.references),
            "",
            "## Impact",
            "",
            report.impact.strip(),
        ]
        return "\n".join(lines) + "\n"


# Bugcrowd's priorities, from P1 to P5, and the priority of each CVSS level. The VRT leaves the
# rating of some entries at "varies", and a CWE can have no entry, so the CVSS level of the
# finding gives the priority then.
PRIORITY_NAMES = {1: "Critical", 2: "Severe", 3: "Moderate", 4: "Low", 5: "Informational"}
PRIORITY_OF_LEVEL = {"critical": 1, "high": 2, "medium": 3, "low": 4, "none": 5}


class BugcrowdFormat:
    """The fields of Bugcrowd's submission form: summary title, target, technical severity,
    URL or location, and description, each under its own heading.

    The technical severity is an entry of Bugcrowd's Vulnerability Rating Taxonomy (VRT), found
    from the CWE of the finding, with the priority that the VRT gives it. Bugcrowd sets the real
    priority when it triages the submission, so the priority here is the VRT's suggestion. The
    target is one of the program's, which only the form lists, so the affected code is given for
    choosing it.
    """

    name = "bugcrowd"
    file_extension = ".bugcrowd.md"

    def render(self, report: Report) -> str:
        severity = report.severity
        lines = [
            "## Summary title",
            "",
            _line(report.title),
            "",
            "## Target",
            "",
            "Choose the program's target that contains this code, or Other:",
            "",
            *(f"- {_where(location)}" for location in report.locations),
            "",
            "## Technical severity",
            "",
            *_technical_severity(report),
            "",
            f"CVSS 4.0: {severity.level.capitalize()} (score {severity.score:.1f})",
            f"Vector: {severity.vector}",
            "",
            "## URL / Location of vulnerability",
            "",
            *(f"- {_where(location)}" for location in report.locations),
            "",
            "## Description",
            "",
            "### Summary",
            "",
            report.summary.strip(),
            "",
            "### Impact",
            "",
            report.impact.strip(),
            "",
            "### Steps to reproduce",
            "",
            *(
                f"{number}. {_indent(step)}"
                for number, step in enumerate(report.steps_to_reproduce, 1)
            ),
            "",
            *_proof(report, "#### Proof of concept"),
            "### Suggested fix",
            "",
            report.fix.strip(),
            "",
            "### References",
            "",
            *(f"- {reference}" for reference in report.references),
        ]
        return "\n".join(lines) + "\n"


def default_formats() -> dict[str, ReportFormat]:
    return {
        format.name: format for format in (MarkdownFormat(), HackerOneFormat(), BugcrowdFormat())
    }


def _technical_severity(report: Report) -> list[str]:
    """The VRT entry of the first CWE of the report that the VRT maps, and its priority."""
    level = report.severity.level
    from_cvss = PRIORITY_OF_LEVEL[level]
    cwes = cwes_of(report)
    for cwe in cwes:
        if cwe in VRT_BY_CWE:
            names, priority = VRT_BY_CWE[cwe]
            category = f"VRT category: {' > '.join(names)} ({cwe})"
            if priority is not None:
                return [category, f"Priority: {_priority(priority)}"]
            return [
                category,
                f"Priority: {_priority(from_cvss)}, from the CVSS level {level}, because the VRT "
                "rating of this entry varies",
            ]
    where = f"for {', '.join(cwes)}" if cwes else "without a CWE"
    return [
        f"VRT category: the VRT has no entry {where}, choose the closest one in the form",
        f"Priority: {_priority(from_cvss)}, from the CVSS level {level}",
    ]


def _priority(number: int) -> str:
    return f"P{number} ({PRIORITY_NAMES[number]})"


def cwes_of(report: Report) -> list[str]:
    """The CWEs of the report, from the CWE entries among its references, in their order. The
    report service makes sure that the CWE of every finding has its entry there (F6, test 1)."""
    found = []
    for reference in report.references:
        match = CWE_ENTRY.match(reference)
        if match and f"CWE-{int(match.group(1))}" not in found:
            found.append(f"CWE-{int(match.group(1))}")
    return found


def _weakness(report: Report) -> str:
    """The CWE of the report as the weakness field names it, with its entry."""
    cwes = cwes_of(report)
    if not cwes:
        return "No CWE: choose the closest weakness in the form."
    return ", ".join(f"{cwe} ({CWE_URL.format(number=cwe[4:])})" for cwe in cwes)


def _where(location: Location) -> str:
    """A file and its lines, as the report preview shows them (docs/ui-mockups.md)."""
    if location.start_line == location.end_line:
        return f"{_line(location.file)}, line {location.start_line}"
    return f"{_line(location.file)}, lines {location.start_line} to {location.end_line}"


def _proof(report: Report, heading: str) -> list[str]:
    """The approved PoC guide, when the report has one (docs/poc.md): its steps, how its latest
    check ended, and the PoC in a fence longer than any run of backticks in it. The platform
    formats put it under their steps to reproduce, which go into one field of the form."""
    proof = report.proof
    if proof is None:
        return []
    fence = "`" * max(3, max((len(run) for run in re.findall(r"`+", proof.poc)), default=0) + 1)
    return [
        heading,
        "",
        f"These steps reproduce the issue on a local copy of {_line(proof.target)}.",
        "",
        *(f"{number}. {_indent(step)}" for number, step in enumerate(proof.steps, 1)),
        "",
        *([_line(proof.checked), ""] if proof.checked else []),
        "The same steps as HTTP requests, where {{nonce}} is a random text for each run and the "
        "last answer contains success.body_contains when the issue is there:",
        "",
        f"{fence}json",
        proof.poc.strip(),
        fence,
        "",
    ]


def _line(text: str) -> str:
    """A title or a file name is one line, whatever the text has in it, so it can't start a
    section of its own."""
    return " ".join(text.split())


def _indent(step: str) -> str:
    """A step that has more than one line keeps its lines under the step's number."""
    first, *rest = step.strip().splitlines() or [""]
    return "\n".join([first, *(f"   {line}" if line.strip() else "" for line in rest)])
