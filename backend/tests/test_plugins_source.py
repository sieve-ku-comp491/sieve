"""Plug-in folders on GitHub and GitLab: the URLs Sieve takes, and fetching a folder at a commit,
from a local repository served over file://, so these tests need no network."""

import os
import subprocess
from pathlib import Path

import pytest

from app.plugins import source
from app.plugins.package import PluginRefused, check, read_zip
from app.plugins.source import fetch, parse_url
from app.scan import CheckoutExporter

FIXTURE = Path(__file__).with_name("plugin_fixture")
FILES = {path.name: path.read_bytes() for path in FIXTURE.iterdir()}
SHA = "2aa4cc14f251e4a780e94e200aed6b36a5b15c21"


@pytest.mark.parametrize(
    ("url", "clone_url", "commit", "folder"),
    [
        (
            f"https://github.com/owner/repo/tree/{SHA}/plugins/njsscan",
            "https://github.com/owner/repo.git",
            SHA,
            "plugins/njsscan",
        ),
        (
            f"https://GitHub.com/owner/repo.js/tree/{SHA}/",
            "https://github.com/owner/repo.js.git",
            SHA,
            "",
        ),
        (
            f"https://github.com/owner/repo/tree/{SHA}/my%20plugins/a",
            "https://github.com/owner/repo.git",
            SHA,
            "my plugins/a",
        ),
        (
            f"https://gitlab.com/group/sub/repo/-/tree/{SHA}/njsscan",
            "https://gitlab.com/group/sub/repo.git",
            SHA,
            "njsscan",
        ),
        (
            f"https://gitlab.com/group/repo/-/tree/{SHA}",
            "https://gitlab.com/group/repo.git",
            SHA,
            "",
        ),
    ],
)
def test_the_page_of_a_folder_at_a_commit(url, clone_url, commit, folder):
    parsed = parse_url(url)
    assert (parsed.clone_url, parsed.commit, parsed.folder) == (clone_url, commit, folder)
    assert parse_url(str(parsed)) == parsed


@pytest.mark.parametrize(
    ("url", "reason"),
    [
        ("https://github.com/owner/repo", "the page of the plug-in's folder at a commit"),
        ("https://github.com/owner/repo/tree/main/plugins/a", "at a commit"),
        # Git takes a short hash for the branch or tag of that name, if there is one.
        (f"https://github.com/owner/repo/tree/{SHA[:7]}/plugins/a", "<full commit hash>"),
        (f"https://gitlab.com/group/repo/-/tree/{SHA[:39]}/a", "<full commit hash>"),
        (f"https://github.com/owner/repo/blob/{SHA}/plugin.toml", "at a commit"),
        (
            "https://gitlab.com/group/repo/-/tree/main/a",
            "https://gitlab.com/<owner>/<repository>/-/tree/",
        ),
        (
            f"https://example.com/owner/repo/tree/{SHA}",
            "from github.com and gitlab.com, not from example",
        ),
        (f"https://github.com.example.com/o/r/tree/{SHA}", "not from github.com.example.com"),
        (f"http://github.com/owner/repo/tree/{SHA}", "must start with https://"),
        (f"https://user:secret@github.com/owner/repo/tree/{SHA}", "user name or password"),
        (f"https://github.com/owner/repo/tree/{SHA}/../../x", "needs a path"),
        ("file:///etc", "must start with https://"),
        ("", "is empty"),
    ],
)
def test_any_other_address_is_refused(url, reason):
    with pytest.raises(PluginRefused) as refused:
        parse_url(url)
    assert reason in str(refused.value)
    assert "secret" not in str(refused.value)


def git(repo: Path, *args: str) -> str:
    settings = {"GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
    command = ["git", "-C", str(repo), "-c", "user.name=t", "-c", "user.email=t@example.com", *args]
    done = subprocess.run(
        command, capture_output=True, text=True, check=True, env=os.environ | settings
    )
    return done.stdout.strip()


@pytest.fixture(scope="module")
def repository(tmp_path_factory) -> dict:
    """The fixture plug-in in plugins/fixture, a folder with a link, and a commit that no branch
    or tag holds, which stands in for one pushed to a fork."""
    repo = tmp_path_factory.mktemp("repository")
    git(repo, "init", "-q", "-b", "main")
    git(repo, "config", "uploadpack.allowAnySHA1InWant", "true")
    git(repo, "config", "uploadpack.allowFilter", "true")
    folder = repo / "plugins" / "fixture"
    folder.mkdir(parents=True)
    for name, content in FILES.items():
        (folder / name).write_bytes(content)
    # git archive would leave this file out if the repository could ask it to.
    (repo / ".gitattributes").write_text("run.sh export-ignore\n", encoding="utf-8")
    (repo / "linked").mkdir()
    (repo / "linked" / "environ").symlink_to("/proc/self/environ")
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", "plugin")
    commit = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "--detach")
    git(repo, "commit", "-q", "--allow-empty", "-m", "fork only")
    fork_only = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "main")
    return {"path": repo, "commit": commit, "fork_only": fork_only}


class LocalExporter(CheckoutExporter):
    """Clones the local repository whatever the URL, and records the URL."""

    def __init__(self, repo: Path):
        super().__init__(protocols=("file",))
        self.repo = repo
        self.cloned: list[str] = []

    def zip_folder(self, url, ref, folder, work, max_files):
        self.cloned.append(url)
        return super().zip_folder(self.repo.as_uri(), ref, folder, work, max_files)


def test_a_folder_at_a_commit_is_fetched_as_a_zip_file(repository):
    exporter = LocalExporter(repository["path"])
    url = parse_url(f"https://github.com/o/r/tree/{repository['commit']}/plugins/fixture")
    data = fetch(url, exporter)
    assert exporter.cloned == ["https://github.com/o/r.git"]
    assert read_zip(data) == FILES
    assert check(read_zip(data), []).name == "fixture"


def test_a_branch_named_like_the_commit_doesnt_take_its_place(repository, tmp_path):
    """Its owner could push one after the page was read. Git takes a full hash for the commit."""
    commit, repo = repository["commit"], tmp_path / "repo"
    git(repository["path"], "clone", "-q", ".", str(repo))
    (repo / "plugins" / "fixture" / "run.sh").write_text("other\n", encoding="utf-8")
    git(repo, "commit", "-qam", "changed")
    git(repo, "update-ref", f"refs/heads/{commit}", "HEAD")
    url = parse_url(f"https://github.com/o/r/tree/{commit}/plugins/fixture")
    assert read_zip(fetch(url, LocalExporter(repo))) == FILES


@pytest.mark.parametrize(
    ("commit", "folder", "reason"),
    [
        ("commit", "plugins/missing", "has no folder plugins/missing"),
        ("commit", "plugins/fixture/run.sh", "has no folder plugins/fixture/run.sh"),
        ("fork_only", "plugins/fixture", "is not on a branch or tag"),
    ],
)
def test_a_folder_or_commit_that_isnt_there_is_refused(repository, commit, folder, reason):
    url = parse_url(f"https://github.com/o/r/tree/{repository[commit]}/{folder}")
    with pytest.raises(PluginRefused, match=reason):
        fetch(url, LocalExporter(repository["path"]))


def test_only_the_files_of_the_folder_are_fetched(repository, tmp_path):
    """The repository can be far larger than the plug-in."""
    exporter = CheckoutExporter(protocols=("file",))
    url = repository["path"].as_uri()
    exporter.zip_folder(url, repository["commit"], "plugins/fixture", tmp_path, 1000)
    content = tmp_path / "content.git"
    objects = git(content, "cat-file", "--batch-check=%(objecttype)", "--batch-all-objects")
    assert objects.split().count("blob") == len(FILES)


def test_a_folder_with_too_many_files_is_refused(repository, monkeypatch):
    monkeypatch.setattr(source, "MAX_FILES", len(FILES) - 1)
    url = parse_url(f"https://github.com/o/r/tree/{repository['commit']}/plugins/fixture")
    with pytest.raises(PluginRefused, match="the folder has more than"):
        fetch(url, LocalExporter(repository["path"]))


def test_a_link_in_the_folder_is_refused(repository):
    url = parse_url(f"https://github.com/o/r/tree/{repository['commit']}/linked")
    data = fetch(url, LocalExporter(repository["path"]))
    with pytest.raises(PluginRefused, match="has a link or special file: 'environ'"):
        read_zip(data)


def test_a_folder_over_the_size_limit_is_refused(repository, monkeypatch):
    monkeypatch.setattr(source, "MAX_ZIP_BYTES", 100)
    url = parse_url(f"https://github.com/o/r/tree/{repository['commit']}")
    with pytest.raises(PluginRefused, match="the folder is larger than"):
        fetch(url, LocalExporter(repository["path"]))
