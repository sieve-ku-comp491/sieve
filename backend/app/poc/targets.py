"""The local copies of the target applications that a PoC runs against (app/poc/targets.toml)."""

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path

from app.scan.scope import UrlError, normalize_url

TARGETS_FILE = Path(__file__).with_name("targets.toml")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
NAME = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
USER = re.compile(r"^\d+(:\d+)?$")
FIELDS = {
    "name",
    "repo_url",
    "commit",
    "paths",
    "image",
    "build",
    "port",
    "ready_path",
    "ready_seconds",
    "command",
    "user",
    "read_only",
    "tmpfs",
}


class TargetError(ValueError):
    """targets.toml has an entry that breaks the rules."""


class NoTarget(LookupError):
    """No local copy of the target covers the finding, so its PoC can't run."""


@dataclass(frozen=True)
class Target:
    name: str
    repo_url: str
    commit: str
    paths: tuple[str, ...]
    image: str
    port: int
    ready_path: str = "/"
    ready_seconds: int = 120
    build: str | None = None
    command: tuple[str, ...] | None = None
    # How the target's container runs, for an image that would run as root with a writable
    # file system: the user, a read-only root file system, and folders kept in memory.
    user: str | None = None
    read_only: bool = False
    tmpfs: tuple[str, ...] = ()

    @property
    def base_url(self) -> str:
        """The target as the PoC container reaches it, by its alias on the sandbox network."""
        return f"http://target:{self.port}"

    def covers(self, file: str) -> bool:
        return any(file.startswith(path) for path in self.paths)


def load_targets(path: Path = TARGETS_FILE) -> list[Target]:
    entries = tomllib.loads(path.read_text(encoding="utf-8")).get("target", [])
    targets = []
    for entry in entries:
        unknown = sorted(set(entry) - FIELDS)
        if unknown:
            raise TargetError(f"{entry.get('name')}: unknown keys {', '.join(unknown)}")
        try:
            target = Target(
                name=entry["name"],
                repo_url=normalize_url(entry["repo_url"]),
                commit=entry["commit"],
                paths=tuple(entry["paths"]),
                image=entry["image"],
                port=int(entry["port"]),
                ready_path=entry.get("ready_path", "/"),
                ready_seconds=int(entry.get("ready_seconds", 120)),
                build=entry.get("build"),
                command=tuple(entry["command"]) if "command" in entry else None,
                user=entry.get("user"),
                read_only=entry.get("read_only", False),
                tmpfs=tuple(entry.get("tmpfs", ())),
            )
        except (KeyError, TypeError, UrlError) as error:
            raise TargetError(f"{entry.get('name')}: {error}") from None
        if not NAME.match(target.name):
            raise TargetError(f"{target.name!r} is not a name of lowercase letters and digits")
        if not COMMIT.match(target.commit):
            raise TargetError(f"{target.name}: commit is not a full commit hash")
        if "@sha256:" not in target.image and target.build is None:
            raise TargetError(f"{target.name}: a registry image needs a digest, a built one build")
        if not 1 <= target.port <= 65535:
            raise TargetError(f"{target.name}: port is not a TCP port")
        if not target.ready_path.startswith("/"):
            raise TargetError(f"{target.name}: ready_path doesn't start with /")
        if not target.paths:
            raise TargetError(f"{target.name}: paths is empty")
        if not isinstance(target.read_only, bool):
            raise TargetError(f"{target.name}: read_only is not true or false")
        if not all(isinstance(path, str) and path.startswith("/") for path in target.tmpfs):
            raise TargetError(f"{target.name}: a tmpfs folder doesn't start with /")
        if target.user is not None and not USER.match(target.user):
            raise TargetError(f"{target.name}: user is not a user ID or user:group IDs")
        targets.append(target)
    names = [target.name for target in targets]
    if len(set(names)) != len(names):
        raise TargetError("two targets have the same name")
    return targets


def target_for(
    targets: list[Target], repo_url: str, commit: str | None, files: list[str]
) -> Target:
    """The target that runs the scanned commit with every one of the files in it. A target whose
    path is longer wins, so a lab of PyGoat wins over a target for the whole repository. Raises
    NoTarget, with why, when none does."""
    try:
        url = normalize_url(repo_url)
    except UrlError:
        raise NoTarget(f"{repo_url} is not a repository URL") from None
    if not files:
        raise NoTarget("the finding has no file")
    of_repo = [target for target in targets if target.repo_url == url]
    if not of_repo:
        raise NoTarget(f"no local copy of {url} is listed in targets.toml")
    covering = [t for t in of_repo if all(t.covers(file) for file in files)]
    if not covering:
        raise NoTarget(f"no local copy of {url} runs the code in {', '.join(sorted(set(files)))}")
    target = max(covering, key=lambda t: max(len(path) for path in t.paths if t.covers(files[0])))
    if commit != target.commit:
        raise NoTarget(
            f"the scan is of commit {commit or 'unknown'}, and the local copy {target.name} runs "
            f"commit {target.commit}"
        )
    return target
