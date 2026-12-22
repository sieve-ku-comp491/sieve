"""What an uploaded plug-in is refused for before anything is built (requirement N5,
docs/interfaces.md, "Adding and removing a plug-in"): its zip file, its manifest and the images
its Dockerfile names."""

import io
import stat
import struct
import tarfile
import tracemalloc
import zipfile
from pathlib import Path

import pytest

from app.plugins import package
from app.plugins.dockerfile import unpinned_image
from app.plugins.package import PluginRefused, build_context, check, read_zip
from app.runner import PluginRegistry

PLUGINS = Path(__file__).resolve().parents[2] / "plugins"
FIXTURE = Path(__file__).with_name("plugin_fixture")
FILES = {path.name: path.read_bytes() for path in FIXTURE.iterdir()}
MANIFEST = FILES["plugin.toml"].decode()


def zipped(files: dict[str, bytes | str], method: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", method) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def refusal(data: bytes) -> str:
    with pytest.raises(PluginRefused) as refused:
        read_zip(data)
    return str(refused.value)


# The zip file ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "prefix",
    ["", "fixture/", "fixture\\", "./fixture/"],
    ids=["at the top", "in one folder", "with backslashes", "with a dot"],
)
def test_the_plugins_folder_is_the_top_of_the_zip_file_or_its_only_folder(prefix):
    data = zipped({f"{prefix}{name}": content for name, content in FILES.items()})
    assert read_zip(data) == FILES


def test_folders_and_the_files_macos_adds_are_left_out():
    data = zipped(
        {
            "fixture/": b"",
            "fixture/rules/": b"",
            "fixture/rules/a.yml": b"a",
            "fixture/.DS_Store": b"",
        }
        | {f"fixture/{name}": content for name, content in FILES.items()}
        | {"__MACOSX/fixture/._run.sh": b"x"}
    )
    assert read_zip(data) == FILES | {"rules/a.yml": b"a"}


@pytest.mark.parametrize(
    "name", ["../evil", "fixture/../../evil", "/etc/passwd", "..\\evil", "C:\\evil", "C:/evil"]
)
def test_a_path_outside_the_folder_is_refused(name):
    assert "has a path outside its folder" in refusal(zipped(FILES | {name: b"x"}))


@pytest.mark.parametrize("kind", [stat.S_IFLNK, stat.S_IFIFO, stat.S_IFCHR])
def test_a_link_or_special_file_is_refused(kind):
    buffer = io.BytesIO(zipped(FILES))
    with zipfile.ZipFile(buffer, "a") as archive:
        info = zipfile.ZipInfo("environ")
        info.external_attr = (kind | 0o777) << 16
        archive.writestr(info, "/proc/self/environ")
    assert refusal(buffer.getvalue()) == "the zip file has a link or special file: 'environ'"


def test_more_than_the_size_limits_is_refused(monkeypatch):
    monkeypatch.setattr(package, "MAX_BYTES", 3 * package.MB)
    assert "3 MB" in refusal(zipped(FILES | {"big": b"\0" * (3 * package.MB)}))
    monkeypatch.setattr(package, "MAX_FILES", len(FILES))
    assert "more than" in refusal(zipped(FILES | {"one more": b""}))
    assert read_zip(zipped(FILES)) == FILES
    monkeypatch.setattr(package, "MAX_ZIP_BYTES", 100)
    assert "the zip file is larger than" in refusal(zipped(FILES))


def test_a_zip_file_that_lies_about_a_size_is_refused_without_unpacking_it():
    """The file says it holds 10 bytes, and its compressed data unpacks to 50 MB."""
    size = 50_000_000
    data = zipped(FILES | {"bomb": b"\0" * size})
    assert data.count(struct.pack("<I", size)) == 2
    data = data.replace(struct.pack("<I", size), struct.pack("<I", 10))
    tracemalloc.start()
    try:
        assert "can't be read" in refusal(data)
        assert tracemalloc.get_traced_memory()[1] < 5_000_000
    finally:
        tracemalloc.stop()


def test_a_file_that_isnt_a_plain_zip_file_is_refused():
    assert "can't be read" in refusal(b"not a zip file")
    assert "can't be read" in refusal(zipped(FILES)[:-40])
    assert "a method other than deflate" in refusal(zipped(FILES, zipfile.ZIP_LZMA))
    encrypted = zipped({"plugin.toml": MANIFEST})
    # Bit 0 of the flags, in the file's own header and in the zip file's directory.
    encrypted = encrypted.replace(b"PK\x03\x04\x14\x00\x00", b"PK\x03\x04\x14\x00\x01")
    encrypted = encrypted.replace(
        b"PK\x01\x02\x14\x03\x14\x00\x00", b"PK\x01\x02\x14\x03\x14\x00\x01"
    )
    assert "encrypted" in refusal(encrypted)


@pytest.mark.filterwarnings("ignore:Duplicate name")
def test_two_files_of_one_name_are_refused():
    buffer = io.BytesIO(zipped(FILES))
    with zipfile.ZipFile(buffer, "a") as archive:
        archive.writestr("Dockerfile", "FROM scratch\n")
    assert refusal(buffer.getvalue()) == "the zip file has 'Dockerfile' twice"


# The manifest ----------------------------------------------------------------------------


def built_in():
    return PluginRegistry.load(PLUGINS).all()


def test_the_fixture_keeps_every_rule():
    manifest = check(FILES, built_in())
    assert (manifest.name, manifest.image) == ("fixture", "sieve-plugin-fixture:0.0.1")
    assert (manifest.adapter, manifest.build) == ("sarif", None)


@pytest.mark.parametrize("missing", ["plugin.toml", "Dockerfile"])
def test_a_folder_without_a_manifest_or_dockerfile_is_refused(missing):
    files = {name: content for name, content in FILES.items() if name != missing}
    with pytest.raises(PluginRefused, match=f"there is no {missing} at the top"):
        check(files, [])


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ('name = "fixture"', 'name = "Fixture!"', "lowercase letters"),
        ('name = "fixture"', "", "name must be a non-empty string"),
        ('languages = ["*"]', 'languages = ["cobol"]', "unknown languages"),
        ("timeout_seconds = 60", "timeout_seconds = 100000", "timeout_seconds must be"),
        ("timeout_seconds = 60", "network = true", "unknown keys"),
        ("[versions]", "[versions", "plugin.toml: "),
        ('tool = "0.0.1"', 'tool = "1\\u0000"', "tool must be one line"),
        ('adapter = "sarif"', 'adapter = "semgrep"', "adapter must be 'sarif'"),
        (
            "[versions]",
            '[build]\nimage = "sieve-plugin-x:1"\n[versions]',
            "can't have a build step",
        ),
        ("sieve-plugin-fixture:0.0.1", "sieve-plugin-fixture:latest", "needs a version tag"),
        # An image name that the upload could otherwise take from another image.
        (
            "sieve-plugin-fixture:0.0.1",
            "postgres:17",
            "image must be sieve-plugin-fixture:<version>",
        ),
        ("sieve-plugin-fixture:0.0.1", "sieve-plugin-semgrep:1.183.0-16b9e6d", "image must be"),
        ("sieve-plugin-fixture:0.0.1", "sieve-plugin-fixture@sha256:" + "0" * 64, "image must be"),
        ("fixture", "semgrep", "the name semgrep belongs to a plug-in that comes with Sieve"),
        ("fixture", "spotbugs-build", "the name spotbugs-build belongs to a plug-in that comes"),
    ],
)
def test_a_manifest_that_breaks_the_contract_is_refused_with_the_reason(old, new, reason):
    assert old in MANIFEST
    files = FILES | {"plugin.toml": MANIFEST.replace(old, new).encode()}
    with pytest.raises(PluginRefused) as refused:
        check(files, built_in())
    assert reason in str(refused.value)


def test_a_manifest_that_isnt_utf8_or_nests_without_end_is_refused():
    for content in (b"\xff\xfe", b"name = " + b"[" * 100_000):
        with pytest.raises(PluginRefused, match="plugin.toml: "):
            check(FILES | {"plugin.toml": content}, [])


# The Dockerfile --------------------------------------------------------------------------

DIGEST = "sha256:" + "a" * 64


@pytest.mark.parametrize(
    "dockerfile",
    [
        "FROM python:3.14.10-slim\n",
        f"FROM python@{DIGEST}",
        "from python:3.14\r\nRUN true\r\n",
        "ARG X=1\nFROM --platform=$BUILDPLATFORM python:3.14 AS build\nFROM build\nFROM scratch\n",
        "FROM python:3.14 AS Build\nFROM scratch\nCOPY --chmod=755 --from=build /a /a\n",
        "FROM python:3.14\nFROM scratch\nCOPY --from=0 /a /a\nCOPY --from=nginx:1.28 /b /b\n",
        "FROM a:1 AS b\nFROM a:1\nRUN --mount=type=bind,from=b,target=/b --mount=from=c:1 pip a\n",
        # No FROM lines: a comment and the end of a RUN.
        "FROM python:3.14\n# FROM python\nRUN echo \\\n  FROM python\n",
        # No flag and no parser directive: an address, an option of pip and a later comment.
        "FROM python:3.14\nRUN curl 'https://a.test/?b=1,from=c'\nRUN pip --from=c\n# syntax=c\n",
    ],
)
def test_images_with_a_version_or_digest_pass(dockerfile):
    assert unpinned_image(dockerfile) is None


@pytest.mark.parametrize(
    ("dockerfile", "reason"),
    [
        ("FROM python\n", "FROM python: image python needs a version tag"),
        ("FROM python:latest\n", "FROM python:latest: image python:latest needs a version tag"),
        ("  from --platform=linux/amd64 python as build\n", "FROM python: "),
        ("FROM localhost:5000/python\n", "needs a version tag"),
        ("FROM python:3.14\nFROM node\n", "FROM node: "),
        ("FROM python:3.14 AS a\nFROM b\n", "FROM b: "),
        ("FROM \\\n  # the base\n  python:latest\n", "FROM python:latest: "),
        ("FROM python:3.14\nRUN echo \\\\\nFROM node\n", "FROM node: "),
        ("ARG V=latest\nFROM python:${V}\n", "write the image and its version in the line itself"),
        ('FROM "python:latest"\n', "write the image and its version in the line itself"),
        ("FROM python:3.14\nCOPY --chmod=755 --from=nginx /a /a\n", "COPY --from nginx: "),
        ("FROM a:1\nCOPY --from=nginx /a /a\nFROM b:1 AS nginx\n", "COPY --from nginx: "),
        ('FROM a:1\nCOPY --chown="1:1" --"from"=nginx /a /a\n', "COPY --from nginx: "),
        ("FROM a:1 AS b\nONBUILD COPY --from=nginx /a /a\nFROM b\n", "COPY --from nginx: "),
        ("FROM a:1\nRUN --mount=type=bind,from=node,target=/b ls\n", "RUN --mount from node: "),
        ("FROM a:1\nRUN --mount='target=/a b,FROM=node' ls\n", "RUN --mount from node: "),
        # COPY takes the number of a stage, and RUN an image of that name.
        ("FROM a:1\nRUN --mount=from=0,target=/b ls\n", "RUN --mount from 0: "),
        ("FROM \\\n\nnode\n", "FROM node: "),
        ("FR\\\r\r\nOM node\n", "FROM node: "),
        ('{"syntax": "node:1"}\n', "it has no FROM line"),
    ],
)
def test_an_image_without_a_version_is_refused_naming_it(dockerfile, reason):
    assert reason in unpinned_image(dockerfile)
    with pytest.raises(PluginRefused, match="^Dockerfile: "):
        check(FILES | {"Dockerfile": dockerfile.encode()}, [])


@pytest.mark.parametrize(
    "line",
    [
        "# syntax=docker/dockerfile:latest",
        "# syntax=docker/dockerfile:1",
        "# escape=`",
        "# check=skip=all",
        "//SYNTAX = node",
    ],
)
@pytest.mark.parametrize("above", ["", "\ufeff", "#!/bin/sh\n", "# our plug-in\n"])
def test_a_parser_directive_is_refused(above, line):
    """After `# escape=`, for example, Docker takes the second FROM for a line of its own."""
    dockerfile = f"{above}{line}\nFROM a:1\nRUN true \\\nFROM node\n"
    assert unpinned_image(dockerfile).startswith(f"{line}: remove this line")


@pytest.mark.parametrize("name", ["RUN", "COPY", "ADD", "ONBUILD RUN"])
def test_a_here_document_is_refused(name):
    """Its last line can hide the FROM after it from the check, but not from Docker."""
    reason = unpinned_image(f"FROM a:1\n{name} <<'E\\' /b\ntrue\nE\\\nFROM node\n")
    assert reason.startswith(f"{name.split()[-1]} <<: put the lines of the here-document in a file")


@pytest.mark.parametrize("control", ["\x00", "\x0b", "\x1c", "\x1f", "\x7f", "\x85"])
def test_a_control_character_is_refused(control):
    """Python takes 0x1c for a blank line, which goes on with the RUN. For Docker it ends it, so
    the second FROM is a line of its own."""
    reason = unpinned_image(f"FROM a:1\nRUN echo \\\n{control}\nFROM node\n")
    assert reason.startswith(f"it has the control character U+{ord(control):04X}")


def test_a_dockerfile_that_isnt_utf8_is_refused():
    """Docker takes the byte 0x85 for a space, so what follows it here is a flag."""
    dockerfile = b"FROM a:1\nRUN \x85--mount=from=node,target=/b ls\n"
    with pytest.raises(PluginRefused, match="Dockerfile: it isn't UTF-8 text"):
        check(FILES | {"Dockerfile": dockerfile}, [])


@pytest.mark.parametrize("name", [path.name for path in PLUGINS.iterdir() if path.is_dir()])
def test_the_dockerfiles_of_our_own_plugins_pass(name):
    assert unpinned_image((PLUGINS / name / "Dockerfile").read_text(encoding="utf-8")) is None


def test_the_build_context_holds_the_files_and_lets_each_one_run():
    with tarfile.open(fileobj=io.BytesIO(build_context(FILES | {"rules/a.yml": b"a"}))) as tar:
        assert {m.name: tar.extractfile(m).read() for m in tar} == FILES | {"rules/a.yml": b"a"}
        assert {m.mode for m in tar} == {0o755}
