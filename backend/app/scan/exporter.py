"""Clones a repository from the scope file and exports the files of one commit (requirement F2,
docs/interfaces.md).

Git runs with no system or user configuration, no credential helper, no prompts, no redirects
and HTTPS as the only protocol, so only a public repository can be cloned, and only from the URL
in the scope entry. Two clones are made:

1. A clone with commits only (--filter=tree:0) resolves the requested ref and checks that the
   commit is reachable from a branch or tag. GitHub serves a commit pushed to any fork through
   the original repository's URL, so a commit outside the branches and tags is refused.
   GIT_NO_LAZY_FETCH keeps Git from downloading a missing commit while checking.
2. A shallow fetch of that one commit, whose files git archive writes as a tar stream.

The export keeps regular files and folders only. Symbolic links and the tools' own ignore and
configuration files are left out, and the repository's attributes that git archive applies are
turned off, so the scanned code can't decide what is scanned or change the files' bytes.
"""

import os
import re
import shutil
import stat
import subprocess
import tarfile
from functools import partial
from pathlib import Path, PurePosixPath
from resource import RLIMIT_FSIZE, setrlimit

from app.scan.scope import ScopeEntry

IGNORED_FILES = frozenset({".semgrepignore", ".gitleaks.toml", ".gitleaksignore", ".bandit"})
FULL_HASH = re.compile(r"[0-9a-f]{40}")
REF = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/+-]{0,199}")
DEFAULT_REF = "HEAD"
# Overrides every .gitattributes of the repository: git archive would otherwise leave files out
# (export-ignore), rewrite them (export-subst, ident) or convert their encoding and line endings
# (working-tree-encoding, text, eol, filter), so the analyzers would not see the committed bytes.
EXPORT_ATTRIBUTES = (
    "* -export-ignore -export-subst -text -eol -ident -filter -working-tree-encoding\n"
)

GIT_OPTIONS = (
    "-c", "credential.helper=",
    "-c", "credential.interactive=false",
    "-c", "core.askPass=",
    "-c", "http.followRedirects=false",
    "-c", "submodule.recurse=false",
    "-c", "fetch.recurseSubmodules=false",
)  # fmt: skip
# Variables a Git process on Windows needs to start and reach the network.
PASSED_VARIABLES = ("PATH", "SYSTEMROOT", "TEMP", "TMP")


class ExportError(RuntimeError):
    """The clone or the export failed. The message says why, for the scan's error."""


class RefError(ValueError):
    """A requested commit that is not a commit hash, branch or tag name."""


def split_ref(ref: str | None) -> tuple[str | None, str | None]:
    """(commit_sha, requested_ref) for the scans table: a full hash goes in commit_sha, and a
    branch, tag or short hash in requested_ref. No ref means the default branch."""
    if ref is None or ref == "":
        return None, DEFAULT_REF
    if FULL_HASH.fullmatch(ref.lower()):
        return ref.lower(), None
    if (
        not REF.fullmatch(ref)
        or ".." in ref
        or "//" in ref
        or ref.endswith(("/", ".", ".lock"))
        or "/." in ref
    ):
        raise RefError(f"{ref!r} is not a commit hash, branch or tag name")
    return None, ref


# The most that the files of a commit may take, together and before Git packs them. Anyone can add
# a repository by its link, and a few large ones would fill the disk.
MAX_BYTES = 1 << 30
# What a repository of that size takes while it is exported: what Git fetches, the archive and the
# files. Without this much space, nothing is fetched. The checkouts of earlier scans are kept, so a
# disk does fill up, and the database is on it too.
MIN_FREE_BYTES = 3 * MAX_BYTES
# What Git prints when it can't write a file any larger.
TOO_LARGE = b": File too large\n"


class CheckoutExporter:
    def __init__(
        self,
        timeout_seconds: int = 600,
        protocols: tuple[str, ...] = ("https",),
        max_bytes: int = MAX_BYTES,
    ):
        self.timeout_seconds = timeout_seconds
        self.protocols = protocols
        self.max_bytes = max_bytes

    def export(self, entry: ScopeEntry, ref: str, dest: Path) -> str:
        """Writes the files of the commit that ref names to dest, which must not exist yet, and
        returns the full commit hash. Raises ExportError when the clone fails or the commit is
        not reachable from a branch or tag of the repository."""
        work = dest.parent / (dest.name + ".git-work")
        _remove(work)
        work.mkdir(parents=True)
        try:
            sha, content = self._fetch(work, entry.url, ref)
            archive = work / "commit.tar"
            self._archive(work, content, "tar", sha, archive, f"git archive of {sha} failed")
            extract(archive, dest)
        finally:
            _remove(work)
        return sha

    def zip_folder(
        self, url: str, ref: str, folder: str, work: Path, max_files: int
    ) -> tuple[str, Path]:
        """Writes one folder of the commit that ref names to a zip file, for a plug-in that is
        added from a repository (app.plugins.source). Returns the full commit hash and the file,
        which is in work, an empty folder. An empty folder name is the whole repository. Raises
        ExportError as export() does, and for a folder the commit doesn't have or with more than
        max_files files.

        The repository can be of any size, so the commit is fetched without its files, and then
        only the files of the folder are."""
        sha, content = self._fetch(work, url, ref, "--filter=blob:none")
        tree = f"{sha}:{folder}"
        listed = self._git(
            work,
            "-C", str(content), "ls-tree", "-r", "--format=%(objecttype) %(objectname)", tree,
            failure=f"commit {sha} of {url} has no folder {folder}",
        )  # fmt: skip
        files = [line.split()[1] for line in listed.splitlines() if line.startswith("blob ")]
        if len(files) > max_files:
            raise ExportError(f"the folder has more than {max_files} files")
        if files:
            self._git(
                work,
                "-C", str(content), "fetch", "--quiet", "--no-tags", "--no-write-fetch-head",
                "--no-recurse-submodules", "--filter=blob:none", "--stdin", "origin",
                failure=f"fetching the folder {folder} from {url} failed",
                stdin="\n".join(sorted(set(files))),
            )  # fmt: skip
        archive = work / "folder.zip"
        self._archive(work, content, "zip", tree, archive, f"git archive of {tree} failed")
        return sha, archive

    def _fetch(self, work: Path, url: str, ref: str, *options: str) -> tuple[str, Path]:
        """The full hash of the commit that ref names, and a repository in work that holds it,
        fetched with these options of git fetch."""
        commit_sha, requested = split_ref(ref)
        ref = commit_sha or requested or DEFAULT_REF
        if shutil.disk_usage(work).free < MIN_FREE_BYTES:
            raise ExportError(
                f"less than {MIN_FREE_BYTES >> 30} GB of this Sieve's disk is free, so nothing "
                "was fetched"
            )
        refs = work / "refs.git"
        self._git(
            work,
            "clone", "--quiet", "--bare", "--filter=tree:0", "--no-recurse-submodules",
            "--", url, str(refs),
            failure=f"cloning {url} failed",
        )  # fmt: skip
        sha = self._resolve(work, refs, ref, url)

        content = work / "content.git"
        self._git(work, "init", "--quiet", "--bare", str(content), failure="git init failed")
        (content / "info").mkdir(exist_ok=True)
        (content / "info" / "attributes").write_text(EXPORT_ATTRIBUTES, encoding="utf-8")
        # With a filter, Git fetches only from a remote that is known to send the rest later.
        for name, value in (("url", url), ("promisor", "true")):
            self._git(
                work, "-C", str(content), "config", f"remote.origin.{name}", value,
                failure="git config failed",
            )  # fmt: skip
        self._git(
            work,
            "-C", str(content), "fetch", "--quiet", "--depth=1", "--no-tags",
            "--no-recurse-submodules", *options, "--", "origin", sha,
            failure=f"fetching commit {sha} from {url} failed",
        )  # fmt: skip
        return sha, content

    def _archive(
        self, work: Path, content: Path, kind: str, tree: str, archive: Path, failure: str
    ) -> None:
        with archive.open("wb") as out:
            self._git(
                work,
                "-C", str(content), "archive", f"--format={kind}", tree,
                failure=failure, stdout=out,
            )  # fmt: skip

    def _resolve(self, work: Path, refs: Path, ref: str, url: str) -> str:
        """The full hash of ref, if it is reachable from a branch or tag of the clone. The error
        leaves out Git's own output, which says nothing more and differs between Git builds."""
        not_found = (
            f"commit {ref} is not on a branch or tag of {url}"
            if FULL_HASH.fullmatch(ref)
            else f"{ref} is not a branch, tag or commit on a branch or tag of {url}"
        )
        resolved = self._git(
            work,
            "-C", str(refs), "rev-parse", "--verify", "--quiet", "--end-of-options",
            f"{ref}^{{commit}}",
            failure=not_found, git_output=False,
        )  # fmt: skip
        sha = resolved.strip()
        containing = self._git(
            work,
            "-C", str(refs), "for-each-ref", "--count=1", "--format=%(refname)",
            f"--contains={sha}", "refs/heads", "refs/tags",
            failure=not_found, git_output=False,
        )  # fmt: skip
        if not containing.strip():
            raise ExportError(not_found)
        return sha

    def _git(
        self,
        work: Path,
        *args: str,
        failure: str,
        stdout=None,
        stdin: str = "",
        git_output: bool = True,
    ) -> str:
        home = work / "home"
        home.mkdir(exist_ok=True)
        env = {name: os.environ[name] for name in PASSED_VARIABLES if name in os.environ}
        env |= {
            "HOME": str(home),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": ":".join(self.protocols),
            "GIT_NO_LAZY_FETCH": "1",
            "LC_ALL": "C",
        }
        try:
            completed = subprocess.run(
                ["git", *GIT_OPTIONS, *args],
                env=env,
                input=stdin.encode(),
                stdout=stdout if stdout is not None else subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=self.timeout_seconds,
                check=False,
                # No file that Git writes gets larger: neither what it downloads nor the archive.
                preexec_fn=partial(setrlimit, RLIMIT_FSIZE, (self.max_bytes, self.max_bytes)),
                # Git keeps ignoring the signal of that limit, as Python does. The signal would end
                # it without a word, and this way it says what is wrong.
                restore_signals=False,
            )
        except subprocess.TimeoutExpired:
            raise ExportError(f"{failure}: no answer within {self.timeout_seconds} s") from None
        except OSError as error:
            raise ExportError(f"{failure}: can't run git: {error}") from None
        if completed.returncode != 0:
            if TOO_LARGE in completed.stderr:
                raise ExportError(f"the repository is larger than {self.max_bytes >> 20:,} MB")
            detail = _last_line(completed.stderr) if git_output else ""
            raise ExportError(f"{failure}: {detail}" if detail else failure)
        if stdout is not None:
            return ""
        return completed.stdout.decode("utf-8", errors="replace")


def extract(archive: Path, dest: Path) -> tuple[int, dict[str, int]]:
    """Extracts the regular files and folders of a git archive tar file into dest. Returns the
    number of files and what was left out: links and other special files, and ignore files."""
    left_out = {"links and special files": 0, "ignore and configuration files": 0}
    files = 0
    dest.mkdir(parents=True)
    with tarfile.open(archive) as tar:
        keep: list[tarfile.TarInfo] = []
        for member in tar:
            parts = PurePosixPath(member.name).parts
            if not parts or parts[0] == "/" or ".." in parts:
                raise ExportError(f"the archive has a path outside the export: {member.name!r}")
            if member.isdir():
                keep.append(member)
            elif not member.isreg():
                left_out["links and special files"] += 1
            elif parts[-1] in IGNORED_FILES:
                left_out["ignore and configuration files"] += 1
            else:
                keep.append(member)
                files += 1
        try:
            tar.extractall(dest, members=keep, filter="data")
        except (OSError, tarfile.TarError) as error:
            raise ExportError(f"extracting the files failed: {error}") from None
    return files, left_out


def _last_line(stderr: bytes) -> str:
    lines = [line.strip() for line in stderr.decode("utf-8", "replace").splitlines()]
    lines = [line for line in lines if line]
    return lines[-1][:500] if lines else ""


def _remove(path: Path) -> None:
    """Removes a folder. Git makes its pack files read-only, which stops rmtree on Windows."""

    def make_writable(function, name, _error):
        os.chmod(name, stat.S_IWRITE)
        function(name)

    if path.exists():
        shutil.rmtree(path, onexc=make_writable)
