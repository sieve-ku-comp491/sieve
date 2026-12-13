"""The platform module (stretch goals S3 and S4, docs/platform.md): a bug bounty program's scope
imported from HackerOne, the check that a report is on an asset in it, and submission to the
mock platform server only."""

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
from app.platform.submit import (
    MOCK_PLATFORM_URL,
    Submission,
    SubmissionRefused,
    check_platform_url,
    submit_report,
)

__all__ = [
    "MOCK_PLATFORM_URL",
    "Asset",
    "Credentials",
    "HackerOneClient",
    "HackerOneError",
    "NoProgramScope",
    "OutsideProgramScope",
    "ProgramScope",
    "Submission",
    "SubmissionRefused",
    "check_handle",
    "check_platform_url",
    "check_report",
    "load_scope",
    "save_scope",
    "submit_report",
]
