"""The PoC service: a report's PoC guide and the sandbox check of its PoC (docs/poc.md).

It drafts a guide through LLMClient, keeps every version, and runs the PoC of an approved
version in the sandbox, against the local copy of the target that runs the scanned commit. The
rules are here, in the service, so the API, the worker and the CLI keep the same ones.
"""

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime

from app.llm import LLMClient, StopReason, load_template
from app.poc.guide import TEMPLATE, parse_guide, prompt_values
from app.poc.models import NoGuide, PocCheck, PocDraftError, PocGuide, PocInvalid, problems
from app.poc.sandbox import Sandbox
from app.poc.store import PocStore
from app.poc.targets import Target, target_for
from app.reports.models import FindingContext, NotApproved, ProofOfConcept, StaleVersion
from app.reports.store import ReportStore

# deepseek-flash thinks before it answers, as for a report's draft (app.reports.service).
DEFAULT_MAX_TOKENS = 12000
# How often an answer that is not a guide is asked for again, each time with what was wrong.
RETRIES = 1


class PocService:
    def __init__(
        self,
        store: PocStore,
        reports: ReportStore,
        targets: list[Target],
        client: LLMClient | None = None,
        sandbox: Sandbox | None = None,
        model: str | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        """client and sandbox are None where nothing is drafted or run, such as the API, which
        has neither LLM keys nor the Docker socket."""
        self.store = store
        self.reports = reports
        self.targets = targets
        self.client = client
        self.sandbox = sandbox
        self.model = model
        self.max_tokens = max_tokens
        self.now = now

    def target(self, report_id: str) -> Target:
        """The local copy that runs the code of the report's findings. Raises NoTarget."""
        finding_ids = self.reports.get_report(report_id).finding_ids
        repo_url, commit = self.store.scan_of(finding_ids)
        files = [location.file for location in self.reports.current_text(report_id).locations]
        return target_for(self.targets, repo_url, commit, files)

    def current(self, report_id: str) -> PocGuide | None:
        guides = self.store.guides(report_id)
        return guides[-1] if guides else None

    def versions(self, report_id: str) -> list[PocGuide]:
        return self.store.guides(report_id)

    def checks(self, report_id: str) -> list[PocCheck]:
        return self.store.checks(report_id)

    def approved_findings(self, report_id: str) -> FindingContext:
        """The context of the report's findings. Raises NotApproved when none of them is
        approved now, such as when the finding was rejected after its report was written, so
        that no guide is drafted, saved, approved or run for it."""
        stored = self.reports.get_report(report_id)
        context = self.reports.finding_context(stored.finding_ids)
        if "approved" not in context.states.values():
            raise NotApproved(["no approved finding in the report"])
        return context

    def draft(self, report_id: str) -> PocGuide:
        """A new guide from the model, as the next version. Raises NotApproved when no finding
        of the report is approved, NoTarget when no local copy runs its code, and PocDraftError
        when the model's answers aren't a guide the sandbox runs. Nothing is saved then."""
        context = self.approved_findings(report_id)
        target = self.target(report_id)
        text = self.reports.current_text(report_id)
        previous = self.current(report_id)
        guide = self._ask(context, text, target)
        return self.store.add_guide(report_id, guide, after=previous.version if previous else 0)

    def edit(
        self,
        report_id: str,
        steps: list[str],
        poc: Mapping[str, object],
        editor: str,
        version: int | None = None,
    ) -> PocGuide:
        """The reviewer's guide, written or changed by hand, as the next version. version is
        the one the reviewer changed, 0 for a first guide. Raises PocInvalid for steps or a PoC
        that break the rules, StaleVersion when a newer version was saved, and NotApproved when
        no finding of the report is approved."""
        self.approved_findings(report_id)
        target = self.target(report_id)
        previous = self.current(report_id)
        newest = previous.version if previous else 0
        if version is not None and version != newest:
            raise StaleVersion(f"version {version} is not the latest, which is version {newest}")
        steps = tuple(step.strip() if isinstance(step, str) else step for step in steps)
        found = problems(steps, dict(poc))
        if found:
            raise PocInvalid(found)
        guide = PocGuide(
            version=0,
            source="reviewer_edit",
            target=target.name,
            steps=steps,
            poc=dict(poc),
            author=editor,
        )
        return self.store.add_guide(report_id, guide, after=newest)

    def approve(self, report_id: str, version: int, approver: str) -> PocGuide:
        """A person's approval of the version they read, which has to be the latest. Only an
        approved PoC runs in the sandbox and goes into the exported report. Raises NotApproved
        when no finding of the report is approved."""
        self.approved_findings(report_id)
        return self.store.approve_guide(report_id, version, approver, self.now())

    def check(self, report_id: str, check_id: str, job_id: str | None = None) -> PocCheck:
        """Runs the PoC of the latest version in the sandbox and records the result. Raises
        NoGuide when there is no guide, NotApproved when the latest version isn't approved or no
        finding of the report is, and NoTarget when no local copy runs the report's code."""
        if self.sandbox is None:
            raise RuntimeError("this PoC service has no sandbox, so it can't run a check")
        self.approved_findings(report_id)
        guide = self.current(report_id)
        if guide is None:
            raise NoGuide(f"report {report_id} has no PoC guide")
        if not guide.approved:
            raise NotApproved([f"PoC guide version {guide.version} is not approved"])
        target = self.target(report_id)
        result = self.sandbox.run(target, guide.poc, check_id)
        return self.store.add_check(report_id, guide.version, result, job_id)

    def proof(self, report_id: str) -> ProofOfConcept | None:
        """The guide that goes into the exported report: the latest version when a person
        approved it, with its latest check. None when there is no such guide."""
        guide = self.current(report_id)
        if guide is None or not guide.approved:
            return None
        check = next((c for c in self.checks(report_id) if c.guide_version == guide.version), None)
        return ProofOfConcept(
            steps=guide.steps,
            poc=json.dumps(guide.poc, indent=2),
            target=guide.target,
            checked=None if check is None else _checked(check),
        )

    def _ask(self, context, text, target: Target) -> PocGuide:
        """The model's guide. An answer that is not a guide is asked for once more, with what
        was wrong, which is a new request, so the cache doesn't answer it."""
        if self.client is None:
            raise RuntimeError("this PoC service has no LLM client, so it can't draft")
        found: list[str] = []
        for retry in range(RETRIES + 1):
            response = self.client.ask(
                load_template(TEMPLATE),
                prompt_values(context, text, target, retry, found),
                context.code,
                model=self.model,
                max_tokens=self.max_tokens,
            )
            if response.stop_reason != StopReason.COMPLETE:
                raise PocDraftError(f"the model's answer ended with {response.stop_reason.value}")
            if response.call_id is None:
                # Every AI decision must link to its logged call (requirement N3).
                raise PocDraftError("the model's call was not logged, so its guide can't be kept")
            try:
                return parse_guide(response.text, target, response.call_id)
            except PocDraftError as error:
                if retry == RETRIES:
                    raise
                found = [str(error)]
        raise AssertionError("unreachable")


def _checked(check: PocCheck) -> str:
    result = {
        "verified": "verified",
        "not_verified": "not verified",
        "error": "could not be run",
    }[check.status]
    image = check.target_image_id or check.target_image
    when = check.finished_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    return f"Checked in an isolated sandbox on {when} against a local copy ({image}): {result}."
