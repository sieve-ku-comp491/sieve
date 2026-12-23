"""The uploaded plug-ins and those turned off, in PostgreSQL (docs/database.md, plugin_uploads and
plugins_off)."""

import uuid
from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from app.runner.manifest import PluginManifest
from app.store.jobs import INSERT_JOB

ADD = "plugin_add"
REMOVE = "plugin_remove"

INSERT_UPLOAD = """
INSERT INTO plugin_uploads (id, job_id, url, archive, manifest)
VALUES (%(id)s, %(job_id)s, %(url)s, %(archive)s, %(manifest)s)
"""

# The status is added or removed for a plug-in that was added, and its job's until then.
UPLOADS = """
SELECT u.id, u.url, u.name, u.log, u.created_at, j.finished_at,
    CASE WHEN u.removed_at IS NOT NULL THEN 'removed' WHEN u.added_at IS NOT NULL THEN 'added'
        ELSE j.status END AS status,
    CASE WHEN u.added_at IS NULL THEN j.error END AS error
FROM plugin_uploads u JOIN jobs j ON j.id = u.job_id
WHERE %(id)s::uuid IS NULL OR u.id = %(id)s::uuid
ORDER BY u.created_at DESC, u.id LIMIT %(limit)s
"""

ADDED = """
SELECT id::text, url, archive, manifest, image_id FROM plugin_uploads
WHERE added_at IS NOT NULL AND removed_at IS NULL ORDER BY name
"""

UPLOAD = "SELECT id::text, url, archive, manifest, image_id FROM plugin_uploads WHERE id = %s"

DESCRIBE = "UPDATE plugin_uploads SET manifest = %s WHERE id = %s"

SET_ADDED = "UPDATE plugin_uploads SET image_id = %s, added_at = now() WHERE id = %s"

FINISH = "UPDATE plugin_uploads SET archive = NULL, log = %s WHERE id = %s"

SET_REMOVED = """
UPDATE plugin_uploads SET removed_at = now()
WHERE name = %s AND added_at IS NOT NULL AND removed_at IS NULL
RETURNING id
"""

TURN_OFF = "INSERT INTO plugins_off (name) VALUES (%s) ON CONFLICT DO NOTHING"
TURN_ON = "DELETE FROM plugins_off WHERE name = %s"


@dataclass(frozen=True)
class Upload:
    """What the worker needs from an upload. Its manifest is None until it passed the checks."""

    id: str
    url: str | None
    archive: bytes | None
    manifest: PluginManifest | None
    image_id: str | None

    @property
    def image(self) -> str:
        return image_name(self.id, self.manifest)


def image_name(upload_id: str, manifest: PluginManifest) -> str:
    """What Docker calls the image of an upload. The name in plugin.toml could also be that of a
    plug-in someone else added, and each would then run or remove the other's image."""
    return f"sieve-upload-{upload_id}:{manifest.image.rpartition(':')[2]}"


class PluginStore:
    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def _connect(self) -> psycopg.Connection:
        return psycopg.connect(self.conninfo, row_factory=dict_row)

    def queue(
        self,
        *,
        url: str | None = None,
        archive: bytes | None = None,
        manifest: PluginManifest | None = None,
    ) -> dict[str, Any]:
        """Records an upload, a URL or a zip file with its manifest, together with the job that
        adds it. Returns it as uploads() does."""
        upload_id = str(uuid.uuid4())
        with self._connect() as conn:
            job = conn.execute(INSERT_JOB, (ADD, Jsonb({"upload_id": upload_id}))).fetchone()
            values = {"id": upload_id, "job_id": job["id"], "url": url, "archive": archive}
            stored = None if manifest is None else Jsonb(manifest.to_dict())
            conn.execute(INSERT_UPLOAD, values | {"manifest": stored})
            return conn.execute(UPLOADS, {"id": upload_id, "limit": 1}).fetchone()

    def uploads(self, limit: int) -> list[dict[str, Any]]:
        """The latest uploads, newest first, with their status."""
        with self._connect() as conn:
            return conn.execute(UPLOADS, {"id": None, "limit": limit}).fetchall()

    def upload(self, upload_id: str) -> Upload:
        with self._connect() as conn:
            return _upload(conn.execute(UPLOAD, (upload_id,)).fetchone())

    def added(self) -> list[Upload]:
        """The uploaded plug-ins that were added and not removed, by name."""
        with self._connect() as conn:
            return [_upload(row) for row in conn.execute(ADDED)]

    def describe(self, upload_id: str, manifest: PluginManifest) -> None:
        """Saves the manifest, once it has passed the checks."""
        with self._connect() as conn:
            conn.execute(DESCRIBE, (Jsonb(manifest.to_dict()), upload_id))

    def set_added(self, upload_id: str, image_id: str) -> None:
        with self._connect() as conn:
            conn.execute(SET_ADDED, (image_id, upload_id))

    def finish(self, upload_id: str, log: str) -> None:
        """Keeps the build's output and drops the zip file, which nothing needs any more."""
        with self._connect() as conn:
            conn.execute(FINISH, (log.replace("\x00", ""), upload_id))

    def remove(self, name: str) -> bool:
        """Takes an uploaded plug-in out of the lists at once and queues the job that removes its
        image. Returns False when no plug-in of that name was uploaded."""
        with self._connect() as conn:
            removed = conn.execute(SET_REMOVED, (name,)).fetchone()
            if removed is None:
                return False
            conn.execute(TURN_ON, (name,))
            conn.execute(INSERT_JOB, (REMOVE, Jsonb({"upload_id": str(removed["id"])})))
            return True

    def off(self) -> set[str]:
        with self._connect() as conn:
            return {row["name"] for row in conn.execute("SELECT name FROM plugins_off")}

    def turn(self, name: str, on: bool) -> None:
        with self._connect() as conn:
            conn.execute(TURN_ON if on else TURN_OFF, (name,))


def _upload(row: dict[str, Any]) -> Upload:
    manifest = row.pop("manifest")
    return Upload(**row, manifest=None if manifest is None else PluginManifest.from_dict(manifest))
