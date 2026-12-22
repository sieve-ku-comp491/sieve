"""The files of an uploaded plug-in, and the checks they pass before Sieve builds its image
(docs/interfaces.md, "Adding and removing a plug-in").

An upload is a zip file: the researcher's own, or the one git archive makes of a folder in a
repository, so both ways in pass the same checks. Its files go from memory to Docker as a tar
file. None is unpacked on the worker's disk or run there.
"""

import io
import re
import stat
import tarfile
import time
import tomllib
import zipfile
import zlib
from collections.abc import Iterable, Mapping
from pathlib import PurePosixPath

from app.plugins.dockerfile import unpinned_image
from app.runner.manifest import PluginManifest

MANIFEST = "plugin.toml"
DOCKERFILE = "Dockerfile"
# app/adapters/sarif.py, the only adapter an uploaded plug-in can name.
ADAPTER = "sarif"
MB = 1024 * 1024
MAX_ZIP_BYTES = 5 * MB
MAX_BYTES = 20 * MB
MAX_FILES = 1000
DRIVE = re.compile(r"[A-Za-z]:")
TAG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}"


class PluginRefused(Exception):
    """An upload that breaks a rule, or whose image can't be built. The message is the reason the
    researcher sees."""


def read_zip(data: bytes) -> dict[str, bytes]:
    """The files of the plug-in's folder in a zip file, by their path in that folder. The folder
    is the zip file's own top, or the only folder at its top."""
    if len(data) > MAX_ZIP_BYTES:
        raise PluginRefused(f"the zip file is larger than {MAX_ZIP_BYTES // MB} MB")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            files = {
                path: _content(archive, info) for path, info in _entries(archive.infolist()).items()
            }
    except (zipfile.BadZipFile, zlib.error, RuntimeError, ValueError, EOFError, OSError) as error:
        raise PluginRefused(f"the zip file can't be read: {error}") from None
    tops = {path.parts[0] for path in files}
    if MANIFEST not in tops and len(tops) == 1:
        (top,) = tops
        files = {path.relative_to(top): content for path, content in files.items()}
    return {path.as_posix(): content for path, content in files.items()}


def _content(archive: zipfile.ZipFile, info: zipfile.ZipInfo) -> bytes:
    """The file's bytes. archive.read() would first unpack all of them, however many there are,
    and only then compare them with the size the zip file announces."""
    with archive.open(info) as file:
        return file.read(info.file_size + 1)


def _entries(infos: Iterable[zipfile.ZipInfo]) -> dict[PurePosixPath, zipfile.ZipInfo]:
    """The zip file's files, refused before anything is unpacked when one of them could leave the
    folder, is a link, or takes the upload over its limits."""
    entries: dict[PurePosixPath, zipfile.ZipInfo] = {}
    size = 0
    for info in infos:
        # Some Windows tools write backslashes.
        name = info.filename.replace("\\", "/")
        path = PurePosixPath(name)
        if not path.parts or path.is_absolute() or ".." in path.parts or DRIVE.match(name):
            raise PluginRefused(f"the zip file has a path outside its folder: {info.filename!r}")
        if stat.S_IFMT(info.external_attr >> 16) not in (0, stat.S_IFREG, stat.S_IFDIR):
            raise PluginRefused(f"the zip file has a link or special file: {info.filename!r}")
        # macOS adds these two to the zip files it makes.
        if name.endswith("/") or path.parts[0] == "__MACOSX" or path.name == ".DS_Store":
            continue
        # The other methods can unpack a few bytes to far more than the size they announce.
        if info.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            raise PluginRefused(f"{info.filename!r} is compressed with a method other than deflate")
        if path in entries:
            raise PluginRefused(f"the zip file has {info.filename!r} twice")
        entries[path] = info
        size += info.file_size
        if len(entries) > MAX_FILES or size > MAX_BYTES:
            raise PluginRefused(
                f"the plug-in has more than {MAX_FILES} files or {MAX_BYTES // MB} MB of them"
            )
    return entries


def check(files: Mapping[str, bytes], built_in: Iterable[PluginManifest]) -> PluginManifest:
    """The manifest of an upload that keeps every rule. Raises PluginRefused with the first rule
    it breaks. built_in are the plug-ins in the plugins folder, whose names and images are taken."""
    for name in (MANIFEST, DOCKERFILE):
        if name not in files:
            raise PluginRefused(f"there is no {name} at the top of the plug-in's folder")
    try:
        manifest = PluginManifest.from_dict(tomllib.loads(files[MANIFEST].decode("utf-8")))
    except (ValueError, RecursionError) as error:
        raise PluginRefused(f"{MANIFEST}: {error}") from None
    if manifest.adapter != ADAPTER:
        raise PluginRefused(
            f"{MANIFEST}: adapter must be {ADAPTER!r}, the only one an uploaded plug-in can use, "
            f"not {manifest.adapter!r}"
        )
    if manifest.build is not None:
        raise PluginRefused(f"{MANIFEST}: an uploaded plug-in can't have a build step")
    # The build gives the image this name, so it must not be able to take another image's.
    repository = f"sieve-plugin-{manifest.name}"
    if not re.fullmatch(rf"{re.escape(repository)}:{TAG}", manifest.image):
        raise PluginRefused(
            f"{MANIFEST}: image must be {repository}:<version>, not {manifest.image}"
        )
    for plugin in built_in:
        images = [plugin.image] + ([plugin.build.image] if plugin.build else [])
        if manifest.name == plugin.name or repository in [i.rsplit(":", 1)[0] for i in images]:
            raise PluginRefused(
                f"{MANIFEST}: the name {manifest.name} belongs to a plug-in that comes with Sieve"
            )
    try:
        problem = unpinned_image(files[DOCKERFILE].decode("utf-8"))
    except UnicodeDecodeError:
        problem = "it isn't UTF-8 text"
    if problem:
        raise PluginRefused(f"{DOCKERFILE}: {problem}")
    return manifest


def build_context(files: Mapping[str, bytes]) -> bytes:
    """The files as the tar file that docker build reads. Every file can be executed, as when
    docker build runs on Windows, because not every zip file says which ones can. The Dockerfile
    comes first: docker build knows a tar file by its first 512 bytes, which a long or non-ASCII
    name doesn't fit in."""
    buffer = io.BytesIO()
    now = int(time.time())
    with tarfile.open(fileobj=buffer, mode="w") as tar:
        for name, content in sorted(files.items(), key=lambda file: file[0] != DOCKERFILE):
            info = tarfile.TarInfo(name)
            info.size = len(content)
            info.mode = 0o755
            info.mtime = now
            tar.addfile(info, io.BytesIO(content))
    return buffer.getvalue()
