"""The platform module (stretch goals S3 and S4, docs/platform.md): a bug bounty program's scope
imported from HackerOne, and the check that a report is on an asset in it."""

from app.platform.hackerone import (
    Asset,
    Credentials,
    HackerOneClient,
    HackerOneError,
    check_handle,
)
from app.platform.scope import (
    NoProgramScope,
    OutsideProgramScope,
    ProgramScope,
    check_report,
    load_scope,
    save_scope,
)

__all__ = [
    "Asset",
    "Credentials",
    "HackerOneClient",
    "HackerOneError",
    "NoProgramScope",
    "OutsideProgramScope",
    "ProgramScope",
    "check_handle",
    "check_report",
    "load_scope",
    "save_scope",
]
