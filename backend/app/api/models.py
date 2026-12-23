"""The request and response bodies of the API. Field names are the column names of
docs/database.md and the field names of docs/finding-format.md."""

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

State = Literal["new", "grouped", "triaged", "edited", "approved", "rejected", "reported"]
Verdict = Literal["true_positive", "false_positive", "unsure"]
Level = Literal["none", "low", "medium", "high", "critical"]
ToolSeverity = Literal["error", "warning", "note", "none"]
PocStatus = Literal["verified", "not_verified", "error"]
POC_STATUS = (
    "the result of the latest sandbox check of the PoC guide of the finding's report "
    "(docs/poc.md): verified, not_verified, or error when the PoC couldn't run. Null when the "
    "report's latest guide has no check, or there is no guide."
)


def storable(value: str) -> str:
    """PostgreSQL text can't hold NUL, and UTF-8 can't encode a lone surrogate, so both are
    refused here as a 422 instead of failing in the database."""
    if "\x00" in value:
        raise ValueError("must not contain a NUL character")
    if any("\ud800" <= char <= "\udfff" for char in value):
        raise ValueError("must not contain a lone surrogate")
    return value


Name = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=200),
    AfterValidator(storable),
]
Text = Annotated[
    str,
    StringConstraints(strip_whitespace=True, min_length=1, max_length=20000),
    AfterValidator(storable),
]
Vector = Annotated[str, StringConstraints(max_length=200), AfterValidator(storable)]


class Health(BaseModel):
    status: str


class AnalyzerRun(BaseModel):
    id: UUID
    plugin: str
    image: str
    image_digest: str | None
    tool_version: str
    rules_version: str
    status: str
    reason: str | None
    exit_code: int | None
    files_scanned: int | None
    result_count: int | None
    dropped_count: int
    started_at: datetime | None
    finished_at: datetime | None


class TriageRun(BaseModel):
    id: UUID
    model: str = Field(description="the model that checks every item")
    second_model: str | None = Field(
        description="the model that decides the items the first leaves unsure, if any"
    )
    budget_usd: float
    cost_usd: float
    status: str
    error: str | None = Field(description="why a failed run stopped")
    grouped_at: datetime | None
    created_at: datetime
    finished_at: datetime | None


class Scan(BaseModel):
    id: UUID
    repo_url: str
    commit_sha: str | None
    requested_ref: str | None
    status: str
    error: str | None
    languages: list[str]
    plugins: list[str] | None = Field(
        description="the plug-ins the scan asked for, or null for every plug-in for its languages"
    )
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    finding_count: int


class ScanDetail(Scan):
    runs: list[AnalyzerRun]
    triage_run: TriageRun | None = Field(description="the scan's latest triage run")
    state_counts: dict[State, int] = Field(
        description="the number of findings in each state, without the hidden ones"
    )
    hidden_count: int = Field(
        description="findings hidden because an earlier review applies to them"
    )


class StartScan(BaseModel):
    repo_url: str = Field(
        max_length=2000,
        description="an https URL of a repository in the scope file, without a user name, "
        "password, port, query or fragment",
        examples=["https://github.com/adeyosemanputra/pygoat"],
    )
    commit: str | None = Field(
        default=None,
        max_length=200,
        description="a full or short commit hash, a branch or a tag. The commit must be on a "
        "branch or tag of the repository. The default branch when left out.",
    )
    plugins: list[Annotated[str, StringConstraints(max_length=64)]] | None = Field(
        default=None,
        min_length=1,
        max_length=50,
        description="the names of the plug-ins to run, from GET /plugins. Each one runs if it "
        "reads a language of the checkout. Every plug-in for those languages when left out.",
        examples=[["semgrep", "bandit"]],
    )


class ScanStarted(BaseModel):
    scan_id: UUID
    job_id: UUID
    repo_url: str = Field(description="the repository URL, normalized as in the scope check")
    status: str


class ScopeRepository(BaseModel):
    url: str = Field(
        description="the repository URL, normalized as in the scope check, which POST /scans "
        "takes as repo_url",
        examples=["https://github.com/adeyosemanputra/pygoat"],
    )
    reason: str = Field(
        description="why it may be scanned, as the scope file or the person who added it says"
    )
    added: bool = Field(
        description="whether the account added it by its link, so that it can remove it again"
    )


class RepositoryLink(BaseModel):
    link: str = Field(
        max_length=2000,
        description="a link to a public repository on GitHub, or to any page of it",
        examples=["https://github.com/adeyosemanputra/pygoat"],
    )
    reason: Name = Field(
        description="why the person may scan it (docs/requirements.md, F2)",
        examples=["A deliberately vulnerable application"],
    )


class AddedRepository(BaseModel):
    url: str = Field(description="the repository URL, which POST /scans takes as repo_url")
    ref: str | None = Field(
        description="the branch, tag or commit whose page the link was, which POST /scans takes "
        "as commit"
    )


class RepositoryUrl(BaseModel):
    url: str = Field(max_length=2000, description="the repository URL as GET /scope gives it")


class SavedApiKey(BaseModel):
    ending: str = Field(description="the last characters of the key, all that Sieve shows of it")
    saved_at: datetime


class ApiProvider(BaseModel):
    name: str = Field(description="the provider's name, which POST /account/keys takes")
    label: str = Field(description="what people call it", examples=["OpenAI"])
    model: str = Field(description="the model that triages with a key of this provider")
    evaluated: bool = Field(description="whether our evaluation measured the model")
    key: SavedApiKey | None = Field(description="the account's key, or null without one")


class AccountOut(BaseModel):
    email: str | None = Field(description="the person's address at the login, or null without one")
    accounts: bool = Field(
        description="whether everyone who signs in has an account of their own. Otherwise there "
        "is one, whose API keys are in .env"
    )
    sign_out_url: str | None
    providers: list[ApiProvider] = Field(
        description="the LLM providers whose API key the account can connect. Empty without "
        "accounts"
    )
    triage_models: list[str] = Field(
        description="the models that triage the account's scans now. Empty while none can"
    )


class ApiKeyIn(BaseModel):
    provider: str = Field(max_length=50)
    key: str = Field(
        min_length=16,
        max_length=500,
        pattern=r"^[!-~]+$",
        description="the API key, which no endpoint gives back",
    )


class ProviderName(BaseModel):
    provider: str = Field(max_length=50)


class TriageStarted(BaseModel):
    triage_run_id: UUID
    job_id: UUID


class PluginInfo(BaseModel):
    name: str = Field(
        description="the plug-in's name, which POST /scans takes in plugins", examples=["semgrep"]
    )
    tool_version: str = Field(description="the version of the analyzer the plug-in runs")
    languages: list[str] = Field(description="the languages it reads, or * for every file")
    enabled: bool = Field(description="false when it is turned off, so no scan runs it")
    uploaded: bool = Field(
        description="whether it was added through Sieve, so it can be removed. The others are "
        "in the plugins folder."
    )
    url: str | None = Field(
        description="the page of the folder it was added from, at its commit on GitHub or "
        "GitLab. Null for a zip file and for a plug-in in the plugins folder."
    )


class PluginUpload(BaseModel):
    """A plug-in that is being added, was added, or was refused."""

    id: UUID
    url: str | None = Field(
        description="the page of its folder at a commit on GitHub or GitLab, or null for a zip file"
    )
    name: str | None = Field(description="its name, once its manifest has passed the checks")
    status: Literal["queued", "running", "failed", "added", "removed"] = Field(
        description="running while the worker fetches the folder, checks it and builds the image"
    )
    error: str | None = Field(description="why it was refused or its image can't be built")
    log: str | None = Field(description="the end of the image build's output")
    created_at: datetime
    finished_at: datetime | None


class AddPlugin(BaseModel):
    url: str = Field(
        max_length=2000,
        description="the page of the plug-in's folder at a commit, with the full commit hash, on "
        "github.com or gitlab.com",
        examples=[
            "https://github.com/owner/repository/tree/2aa4cc14f251e4a780e94e200aed6b36a5b15c21/njsscan"
        ],
    )


class ChangePlugin(BaseModel):
    enabled: bool


class FindingItem(BaseModel):
    """One row of the review queue."""

    id: UUID
    scan_id: UUID
    run_id: UUID
    group_id: UUID | None
    tool: str
    tool_version: str
    rule_id: str
    cwe: list[str]
    message: str
    tool_severity: ToolSeverity
    tool_confidence: str | None
    file: str
    start_line: int
    end_line: int
    language: str | None
    suppressed: bool
    hidden: bool
    carried_review_id: UUID | None
    state: State
    verdict: Verdict | None = Field(
        description="the latest verdict of its triage item, or the reviewer's edit of it. "
        "Empty before triage."
    )
    severity: Level | None = Field(description="the CVSS v4.0 level, from the same place")
    score: float | None = Field(description="the CVSS v4.0 score, from the same place")
    injection_suspected: bool
    group_size: int | None = Field(
        description="the number of findings in its duplicate group, itself included, whatever "
        "the filters: the members of group in the finding detail. Hidden findings are never "
        "grouped, so every member is in the queue. Null when it has no group."
    )
    group_states: dict[State, int] | None = Field(
        description="the number of those members in each state. Null when it has no group."
    )
    poc_status: PocStatus | None = Field(default=None, description=POC_STATUS)


class FindingPage(BaseModel):
    total: int = Field(description="the number of findings that match the filters")
    limit: int
    offset: int
    items: list[FindingItem]


class Location(BaseModel):
    file: str
    start_line: int
    end_line: int
    start_column: int | None
    end_column: int | None
    snippet: str | None
    message: str | None = None


class FlowStep(Location):
    step: int


class Code(BaseModel):
    """Lines of a scanned file, read from the scan's checkout."""

    file: str
    start_line: int = Field(description="the line number of the first line in lines")
    end_line: int
    lines: list[str]


class VerdictOut(BaseModel):
    id: UUID
    triage_run_id: UUID
    finding_id: UUID | None
    group_id: UUID | None
    verdict: Verdict
    reasoning: str
    cited_lines: list[dict[str, Any]]
    injection_suspected: bool
    injection_lines: list[dict[str, Any]]
    model_version: str
    cvss_v4_vector: str
    cvss_v4_score: float
    cvss_v4_level: Level
    cvss_v4_justifications: dict[str, str]
    cvss_v31_vector: str | None
    cvss_v31_score: float | None
    cvss_v31_level: Level | None
    cvss_v31_justifications: dict[str, str] | None
    created_at: datetime
    call_count: int = Field(description="the LLM calls behind the verdict")
    cost_usd: float = Field(description="what those calls cost")


class FindingEdit(BaseModel):
    id: UUID
    verdict_id: UUID
    editor: str
    verdict: Verdict | None
    reasoning: str | None
    cvss_v4_vector: str | None
    cvss_v4_score: float | None
    cvss_v4_level: Level | None
    note: str | None
    created_at: datetime


class Review(BaseModel):
    id: UUID
    decision: Literal["approve", "reject"]
    reviewer: str
    comment: str | None
    verdict_id: UUID | None
    finding_edit_id: UUID | None
    created_at: datetime


class GroupMember(BaseModel):
    id: UUID
    tool: str
    rule_id: str
    message: str
    file: str
    start_line: int
    end_line: int
    cwe: list[str]
    tool_severity: ToolSeverity
    state: State


class Group(BaseModel):
    id: UUID
    method: Literal["rule", "similarity", "llm"]
    rule: str | None
    similarity: float | None
    reason: str
    representative_finding_id: UUID | None
    created_at: datetime
    members: list[GroupMember]


class FindingDetail(BaseModel):
    """One finding in the format of docs/finding-format.md, with what the finding detail
    screen shows next to it."""

    id: UUID
    scan_id: UUID
    run_id: UUID
    group_id: UUID | None
    matched_finding_id: UUID | None
    carried_review_id: UUID | None
    hidden: bool
    tool: str
    tool_version: str
    rule_id: str
    rule_description: str | None
    rule_help_uri: str | None
    cwe: list[str]
    message: str
    tool_severity: ToolSeverity
    tool_score: float | None
    tool_confidence: str | None
    location: Location
    related_locations: list[Location]
    data_flow: list[FlowStep]
    fingerprint: str
    fingerprint_ambiguous: bool
    context_hash: str
    suppressed: bool
    tool_fingerprint: str | None
    language: str | None
    raw: dict[str, Any]
    created_at: datetime
    state: State
    code: Code | None = Field(
        description="the flagged lines with up to 10 lines before and after, at most 200 lines: "
        "a longer finding shows its first lines, and end_line tells where the window stops. "
        "Lines that any finding of the scan masks, such as a secret Gitleaks found, read "
        "REDACTED. Empty when the checkout can't be read."
    )
    verdict: VerdictOut | None = Field(description="the latest verdict of its triage item")
    latest_edit: FindingEdit | None
    edits: list[FindingEdit] = Field(
        description="every edit of the finding, newest first, with the fields of latest_edit"
    )
    reviews: list[Review] = Field(description="newest first")
    carried_review: Review | None = Field(
        description="the earlier review that applies to it from an earlier scan. It decides "
        "the finding when hidden is true, and is a suggestion otherwise."
    )
    group: Group | None
    poc_status: PocStatus | None = Field(default=None, description=POC_STATUS)


SEEN_EDIT = Field(
    description="the latest edit the reviewer saw, from latest_edit of the finding, or null if "
    "it has none. Refused with 409 when another edit was saved since."
)
SEEN_VERDICT = Field(
    description="the verdict the reviewer saw, from verdict of the finding, or null if it has "
    "none. Refused with 409 when the finding was triaged again since."
)


class ReviewIn(BaseModel):
    """An approve or a reject of one finding."""

    model_config = ConfigDict(extra="forbid")

    decision: Literal["approve", "reject"]
    reviewer: Name
    comment: Text | None = None
    finding_edit_id: UUID | None = SEEN_EDIT
    verdict_id: UUID | None = SEEN_VERDICT


class EditIn(BaseModel):
    """Changes to the verdict, the reasoning or the CVSS v4.0 vector. A field left out keeps
    the value of the latest edit, or the AI's."""

    model_config = ConfigDict(extra="forbid")

    editor: Name
    finding_edit_id: UUID | None = SEEN_EDIT
    verdict_id: UUID | None = SEEN_VERDICT
    verdict: Verdict | None = None
    reasoning: Text | None = None
    cvss_v4_vector: Vector | None = Field(
        default=None,
        description="the 11 base metrics. The score and the level are computed from it.",
    )
    note: Text | None = None

    @model_validator(mode="after")
    def changes_something(self) -> "EditIn":
        if self.verdict is None and self.reasoning is None and self.cvss_v4_vector is None:
            raise ValueError("change the verdict, the reasoning or the CVSS vector")
        return self


class ReviewSaved(Review):
    state: State = Field(description="the finding's state after the decision")


class EditSaved(FindingEdit):
    state: State = Field(description="the finding's state after the edit")


JobStatus = Literal["queued", "running", "succeeded", "failed"]
Part = Annotated[str, AfterValidator(storable)]


class DraftJobOut(BaseModel):
    """The latest job that drafted, or is drafting, the report."""

    id: UUID
    status: JobStatus
    error: str | None = Field(description="why a failed draft stopped, such as the budget")


class ReportTextOut(BaseModel):
    """One version of a report's text (docs/interfaces.md, Report schema)."""

    version: int
    source: Literal["llm_draft", "reviewer_edit"]
    llm_call_id: UUID | None
    author: str | None
    title: str
    summary: str
    impact: str
    steps_to_reproduce: list[str]
    fix: str
    references: list[str]
    cvss_v4_vector: str
    cvss_v4_score: float
    cvss_v4_level: Level
    locations: list[dict[str, Any]]
    approved_by: str | None
    approved_at: datetime | None
    created_at: datetime | None


class ExportOut(BaseModel):
    format: str
    path: str = Field(description="the file in the API's exports folder")
    exported_by: str
    exported_at: datetime
    text_version: int


class ReportOut(BaseModel):
    id: UUID
    finding_ids: list[UUID]
    status: Literal["draft", "exported"]
    exported_at: datetime | None = Field(description="when the first export happened")
    exported_by: str | None
    export_path: str | None
    exports: list[ExportOut] = Field(
        description="the files the report was exported as, one per format, oldest first"
    )
    text: ReportTextOut = Field(description="the current version")
    versions: list[ReportTextOut] = Field(description="every version, oldest first")
    markdown: str = Field(description="the current version as the Markdown export lays it out")
    refusals: list[str] = Field(
        description="why the report can't be exported now. Empty when nothing is missing."
    )
    draft_job: DraftJobOut | None


class ItemReport(BaseModel):
    """The report of a finding's triage item, which may not exist yet."""

    report: ReportOut | None
    draft_job: DraftJobOut | None


class DraftQueued(BaseModel):
    report_id: UUID | None = Field(description="null while the first draft is being written")
    draft_job: DraftJobOut | None


class DraftIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: UUID = Field(
        description="an approved finding. For a duplicate group, any approved member: the "
        "report covers every approved member."
    )


class ReportEditIn(BaseModel):
    """Changes to the parts of the text. A part left out stays as it is. The report service
    checks that the result is a complete report (requirement F6)."""

    model_config = ConfigDict(extra="forbid")

    editor: Name
    version: int = Field(ge=1, description="the version the reviewer edited")
    title: Part | None = None
    summary: Part | None = None
    impact: Part | None = None
    steps_to_reproduce: list[Part] | None = None
    fix: Part | None = None
    references: list[Part] | None = None


class TextApprovalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver: Name
    version: int = Field(ge=1, description="the version the reviewer read")


class ExportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    exported_by: Name
    format: str = Field(
        default="markdown",
        description="the report format: markdown, hackerone or bugcrowd. A report is exported "
        "once per format.",
    )


class Exported(BaseModel):
    report_id: UUID
    format: str
    path: str = Field(description="where the file was written, inside the API's exports folder")
    markdown: str = Field(description="the text of the file, which every format writes as Markdown")


class PocJobOut(BaseModel):
    """The latest job that drafts a PoC guide, or runs its check, for the report."""

    id: UUID
    status: JobStatus
    error: str | None = Field(description="why a failed job stopped, such as the budget")


class PocTargetOut(BaseModel):
    """The local copy of the target that the report's PoC runs against (docs/poc.md)."""

    name: str
    image: str
    commit: str
    base_url: str = Field(description="where the PoC container reaches it in the sandbox")


class PocGuideOut(BaseModel):
    """One version of a report's PoC guide."""

    version: int
    source: Literal["llm_draft", "reviewer_edit"]
    llm_call_id: UUID | None
    author: str | None
    target: str
    steps: list[str]
    poc: dict[str, Any] = Field(description="requests and success, as docs/poc.md describes")
    approved_by: str | None
    approved_at: datetime | None
    created_at: datetime | None


class PocCheckOut(BaseModel):
    """One run of a guide's PoC in the sandbox."""

    id: UUID
    guide_version: int
    status: PocStatus
    reason: str
    target: str
    target_image: str
    target_image_id: str | None
    runner_image: str
    runner_image_id: str | None
    log: str
    started_at: datetime
    finished_at: datetime


class PocOut(BaseModel):
    report_id: UUID
    target: PocTargetOut | None = Field(description="null when no local copy runs the code")
    target_problem: str | None = Field(description="why there is no target, else null")
    guide: PocGuideOut | None = Field(description="the current version, null before a guide")
    versions: list[PocGuideOut] = Field(description="every version, oldest first")
    checks: list[PocCheckOut] = Field(description="every check, newest first")
    status: PocStatus | None = Field(
        description="the latest check of the current version, null when it has none"
    )
    guide_job: PocJobOut | None
    check_job: PocJobOut | None


class PocQueued(BaseModel):
    report_id: UUID
    job: PocJobOut


class PocEditIn(BaseModel):
    """A guide written or changed by hand, saved as the next version."""

    model_config = ConfigDict(extra="forbid")

    editor: Name
    version: int = Field(ge=0, description="the version the reviewer changed, 0 for none")
    steps: list[Part] = Field(min_length=1)
    poc: dict[str, Any]


class PocApprovalIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approver: Name
    version: int = Field(ge=1, description="the version the reviewer read")
