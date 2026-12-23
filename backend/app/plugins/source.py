"""Plug-in folders on GitHub and GitLab. The worker fetches them, since the API makes no outside
calls (docs/architecture.md)."""

import re
import tempfile
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from app.plugins.package import MAX_FILES, MAX_ZIP_BYTES, MB, PluginRefused
from app.scan.exporter import CheckoutExporter, ExportError
from app.scan.scope import UrlError, normalize_url

# The page of a folder at a commit, by host. A branch or tag instead of the commit is refused,
# since the plug-in behind it could change. So is a short hash, because Git prefers a branch or tag
# of that name, which the owner could push after the page was read.
FOLDER_PAGE = {
    "github.com": re.compile(
        r"/(?P<repo>[^/]+/[^/]+)/tree/(?P<commit>[0-9a-f]{40})(?:/(?P<folder>.+))?"
    ),
    "gitlab.com": re.compile(
        r"/(?P<repo>[^/]+(?:/[^/]+)+)/-/tree/(?P<commit>[0-9a-f]{40})(?:/(?P<folder>.+))?"
    ),
}
TREE = {"github.com": "tree", "gitlab.com": "-/tree"}


@dataclass(frozen=True)
class FolderUrl:
    host: str
    repo: str
    commit: str
    folder: str

    @property
    def clone_url(self) -> str:
        """With .git, since GitLab redirects the address without it and Git follows none."""
        return f"https://{self.host}/{self.repo}.git"

    def __str__(self) -> str:
        page = f"https://{self.host}/{self.repo}/{TREE[self.host]}/{self.commit}"
        return f"{page}/{quote(self.folder)}" if self.folder else page


def parse_url(url: str) -> FolderUrl:
    """The repository, commit and folder of a page on GitHub or GitLab. Raises PluginRefused for
    any other address."""
    try:
        parts = urlsplit(normalize_url(url))
    except UrlError as error:
        raise PluginRefused(str(error)) from None
    page = FOLDER_PAGE.get(parts.netloc)
    if page is None:
        raise PluginRefused(
            f"Sieve takes plug-ins from {' and '.join(FOLDER_PAGE)}, not from {parts.netloc}. "
            "Upload the folder as a zip file instead."
        )
    match = page.fullmatch(parts.path)
    if match is None:
        raise PluginRefused(
            "the URL must be the page of the plug-in's folder at a commit, such as "
            f"https://{parts.netloc}/<owner>/<repository>/{TREE[parts.netloc]}/"
            "<full commit hash>/<folder>. On GitHub, the y key turns the page of a branch into it."
        )
    return FolderUrl(parts.netloc, match["repo"], match["commit"], unquote(match["folder"] or ""))


def fetch(url: FolderUrl, exporter: CheckoutExporter) -> bytes:
    """The folder as a zip file."""
    with tempfile.TemporaryDirectory(prefix="sieve-plugin-") as work:
        try:
            _, archive = exporter.zip_folder(
                url.clone_url, url.commit, url.folder, Path(work), MAX_FILES
            )
        except ExportError as error:
            raise PluginRefused(str(error)) from None
        if archive.stat().st_size > MAX_ZIP_BYTES:
            raise PluginRefused(f"the folder is larger than {MAX_ZIP_BYTES // MB} MB as a zip file")
        return archive.read_bytes()
