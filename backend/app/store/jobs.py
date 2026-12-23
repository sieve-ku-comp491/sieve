"""The job queue in the jobs table (docs/database.md, docs/architecture.md "Background jobs").

The API creates a scan together with its job in one transaction, so no scan is ever left
without a job. The worker claims the oldest waiting job with SELECT ... FOR UPDATE SKIP LOCKED
and commits before it starts the work. Payloads hold IDs only.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.types.json import Jsonb

from app.store.accounts import LOCAL

INSERT_QUEUED_SCAN = """
INSERT INTO scans (repo_url, commit_sha, requested_ref, plugins) VALUES (%s, %s, %s, %s)
RETURNING id
"""

INSERT_JOB = "INSERT INTO jobs (kind, payload) VALUES (%s, %s) RETURNING id"

CLAIM = """
UPDATE jobs SET status = 'running', started_at = now()
WHERE id = (
    SELECT id FROM jobs
    WHERE status = 'queued' AND kind = ANY(%(kinds)s)
    ORDER BY created_at, id
    LIMIT 1
    FOR UPDATE SKIP LOCKED
)
RETURNING id, kind, payload, account_id
"""

FINISH = """
UPDATE jobs SET status = %(status)s, error = %(error)s, finished_at = now()
WHERE id = %(id)s AND status = 'running'
RETURNING kind, payload
"""

# The plug-in is already gone from the lists, so nobody can ask for the removal again, and
# removing an image a second time does no harm.
INTERRUPTED_REMOVALS = """
UPDATE jobs SET status = 'queued', started_at = NULL
WHERE status = 'running' AND kind = 'plugin_remove'
"""

INTERRUPTED_JOBS = """
UPDATE jobs SET status = 'failed', error = 'interrupted', finished_at = now()
WHERE status = 'running'
RETURNING kind, payload
"""

INTERRUPTED_SCAN = """
UPDATE scans SET status = 'failed', error = 'interrupted', finished_at = now()
WHERE id = %(id)s AND status IN ('queued', 'running')
"""

# A triage run's cost is the sum of its calls, as when it ends (app.triage.run).
FAIL_TRIAGE_RUN = """
UPDATE triage_runs SET status = 'failed', error = %(error)s, finished_at = now(),
    cost_usd = (SELECT coalesce(sum(cost_usd), 0) FROM llm_calls WHERE triage_run_id = %(id)s)
WHERE id = %(id)s AND status = 'running'
"""

# The zip file of an upload is kept only for its job.
INTERRUPTED_UPLOAD = "UPDATE plugin_uploads SET archive = NULL WHERE id = %(id)s"

INTERRUPTED_RUNS = """
UPDATE analyzer_runs SET status = 'failed', reason = 'interrupted', finished_at = now()
WHERE scan_id = %(id)s AND status IN ('pending', 'building', 'running')
"""


@dataclass(frozen=True)
class Job:
    id: str
    kind: str
    payload: dict[str, Any]
    # Whose job it is, so that the worker does it with their data and API keys.
    account_id: str = LOCAL


class PostgresJobQueue:
    def __init__(self, conninfo: str):
        self._conninfo = conninfo

    def create_scan(
        self,
        repo_url: str,
        commit_sha: str | None,
        requested_ref: str | None,
        plugins: Sequence[str] | None = None,
    ) -> tuple[str, str]:
        """A queued scan and the job that runs it, in one transaction. Returns both IDs.
        plugins, if given, are the names of the plug-ins the scan asked for."""
        chosen = list(plugins) if plugins is not None else None
        with psycopg.connect(self._conninfo) as conn:
            scan_id = conn.execute(
                INSERT_QUEUED_SCAN, (repo_url, commit_sha, requested_ref, chosen)
            ).fetchone()[0]
            job = conn.execute(INSERT_JOB, ("scan", Jsonb({"scan_id": str(scan_id)}))).fetchone()
        return str(scan_id), str(job[0])

    def claim(self, kinds: list[str]) -> Job | None:
        """Sets the oldest queued job of these kinds to running, whoever it belongs to, and returns
        it, or None."""
        with psycopg.connect(self._conninfo) as conn:
            row = conn.execute(CLAIM, {"kinds": kinds}).fetchone()
        if row is None:
            return None
        return Job(id=str(row[0]), kind=row[1], payload=row[2], account_id=str(row[3]))

    def finish(self, job_id: str, error: str | None = None) -> None:
        """Marks the job succeeded, or failed with error. A triage run that a failed job leaves
        running ends with it, whatever stopped the job. Otherwise its scan could never be triaged
        again."""
        if error:
            # An error can quote a file, and PostgreSQL can't store a NUL character.
            error = error.replace("\x00", "")
        with psycopg.connect(self._conninfo) as conn:
            ended = conn.execute(
                FINISH,
                {"id": job_id, "status": "failed" if error else "succeeded", "error": error},
            ).fetchone()
            if error and ended is not None:
                kind, payload = ended
                if kind == "triage" and payload.get("triage_run_id"):
                    run = {"id": payload["triage_run_id"], "error": error}
                    conn.execute(FAIL_TRIAGE_RUN, run)

    def recover_interrupted(self) -> list[str]:
        """For a worker that is starting: every job still running was interrupted. Marks it
        failed, with its scan and the scan's unfinished plug-in runs, or with its triage run,
        drops the zip file of an upload, and returns the IDs of those scans so their leftover
        containers can be removed. Only the removal of a plug-in's image is queued again."""
        scan_ids = []
        with psycopg.connect(self._conninfo) as conn:
            conn.execute(INTERRUPTED_REMOVALS)
            for kind, payload in conn.execute(INTERRUPTED_JOBS).fetchall():
                if kind == "scan" and payload.get("scan_id"):
                    scan_ids.append(payload["scan_id"])
                elif kind == "triage" and payload.get("triage_run_id"):
                    run = {"id": payload["triage_run_id"], "error": "interrupted"}
                    conn.execute(FAIL_TRIAGE_RUN, run)
                elif kind == "plugin_add" and payload.get("upload_id"):
                    conn.execute(INTERRUPTED_UPLOAD, {"id": payload["upload_id"]})
            for scan_id in scan_ids:
                conn.execute(INTERRUPTED_SCAN, {"id": scan_id})
                conn.execute(INTERRUPTED_RUNS, {"id": scan_id})
        return scan_ids
