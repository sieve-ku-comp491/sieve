"""The finding endpoint: one finding with everything the finding detail screen shows."""

from collections import defaultdict
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException

from app.adapters import AdapterError, AdapterRegistry, BaseSarifAdapter, Location
from app.api.deps import Settings, get_reader, get_settings
from app.api.models import FindingDetail
from app.checkout import CheckoutReader
from app.store.queries import FindingsReader

router = APIRouter(prefix="/findings", tags=["findings"])

CONTEXT_LINES = 10
# The most lines the code window holds. A finding longer than that, such as a SpotBugs finding
# on a whole class, shows from CONTEXT_LINES before its first line.
MAX_CODE_LINES = 200
LOCATION_FIELDS = ("file", "start_line", "end_line", "start_column", "end_column", "snippet")


@router.get("/{finding_id}", response_model=FindingDetail)
def get_finding(
    finding_id: UUID,
    reader: Annotated[FindingsReader, Depends(get_reader)],
    settings: Annotated[Settings, Depends(get_settings)],
):
    """One finding with its locations, the code around it, its verdict, edits, reviews and
    duplicate group."""
    finding = reader.get_finding(str(finding_id))
    if finding is None:
        raise HTTPException(404, "no such finding")
    finding["location"] = {name: finding[name] for name in LOCATION_FIELDS}
    flagged = reader.flagged_lines(str(finding["scan_id"]), finding["file"])
    finding["code"] = read_code(settings.data_dir, finding, flagged)
    return finding


def read_code(data_dir: Path, finding: dict, flagged: list[dict]) -> dict | None:
    """The flagged lines with up to CONTEXT_LINES lines around them, at most MAX_CODE_LINES in
    all, masked by masked_lines. None when masked_lines can't give the file's lines."""
    lines = masked_lines(data_dir, str(finding["scan_id"]), finding["file"], flagged)
    return None if lines is None else code_window(finding, lines)


def code_window(finding: dict, lines: list[str]) -> dict | None:
    """The part of its file's lines that read_code gives for the finding."""
    first = max(1, finding["start_line"] - CONTEXT_LINES)
    last = min(len(lines), finding["end_line"] + CONTEXT_LINES, first + MAX_CODE_LINES - 1)
    if first > last:
        return None
    return {
        "file": finding["file"],
        "start_line": first,
        "end_line": last,
        "lines": lines[first - 1 : last],
    }


def masked_lines(data_dir: Path, scan_id: str, file: str, flagged: list[dict]) -> list[str] | None:
    """The lines of a file of the scan's checkout in the data folder. flagged holds the adapter
    and lines of every finding of the scan in the same file, and each is masked by that adapter
    the same way as its stored snippets, so a secret Gitleaks found a few lines away doesn't
    show either. None when the file can't be read, or when one of those adapters doesn't exist
    any more, since then nothing says which lines must be masked."""
    registry = AdapterRegistry()
    try:
        adapters = [(registry.get(row["adapter"]), row) for row in flagged]
    except AdapterError:
        return None
    lines = CheckoutReader(checkout_dir(data_dir, scan_id)).read_lines(file)
    if lines is None:
        return None
    for adapter, row in adapters:
        if isinstance(adapter, BaseSarifAdapter) and adapter.masks:
            lines = adapter.mask(lines, Location(file, row["start_line"], row["end_line"]))
    return lines


class ScanCode:
    """The code of a scan's checkout around several findings, masked as in read_code. Every file
    is read once."""

    def __init__(self, data_dir: Path, scan_id: str, flagged: list[dict]):
        """flagged holds the rows of flagged_lines for every file that is asked for."""
        self._data_dir = data_dir
        self._scan_id = scan_id
        self._flagged = defaultdict(list)
        for row in flagged:
            self._flagged[row["file"]].append(row)
        self._lines: dict[str, list[str] | None] = {}
        self._adapters = AdapterRegistry()

    def window(self, finding: dict) -> dict | None:
        file = finding["file"]
        if file not in self._lines:
            flagged = self._flagged[file]
            self._lines[file] = masked_lines(self._data_dir, self._scan_id, file, flagged)
        lines = self._lines[file]
        return None if lines is None else code_window(finding, lines)

    def hides(self, file: str, start: int, end: int) -> bool:
        """Whether one of these lines is masked. It is known without the checkout too, from the
        findings on the lines."""
        return any(
            row["start_line"] <= end and row["end_line"] >= start and self._masks(row["adapter"])
            for row in self._flagged[file]
        )

    def _masks(self, name: str) -> bool:
        """Nothing says which lines an adapter that doesn't exist any more must mask, so they
        all count as masked."""
        try:
            adapter = self._adapters.get(name)
        except AdapterError:
            return True
        return isinstance(adapter, BaseSarifAdapter) and adapter.masks


def checkout_dir(data_dir: Path, scan_id: str) -> Path:
    return data_dir / "scans" / scan_id / "src"
