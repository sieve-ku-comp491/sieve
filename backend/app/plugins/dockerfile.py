"""The images a Dockerfile takes from outside, so that a plug-in whose base image isn't pinned is
refused before anything is built (requirement N6). It reads the file as Docker does, and refuses
the two things that would have Docker read the lines after them in another way: a parser directive
and a here-document."""

import re
from collections.abc import Iterator
from itertools import takewhile

from app.runner.manifest import ManifestError, check_image

# Every control character but tab and the line ends. Nobody sees them in the file, and Docker
# doesn't take the same ones for spaces as Python does.
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
COMMENT = re.compile(r"\s*(?:#|//)")
# A parser directive, which is one of the comments at the top of the file. `# syntax=` has Docker
# fetch and run another parser, and `# escape=` changes the character that continues a line.
DIRECTIVE = re.compile(COMMENT.pattern + r"\s*(?:syntax|escape|check)\s*=", re.I)
# A backslash at the end of a line continues it, unless another backslash comes before it.
CONTINUED = re.compile(r"(?<!\\)\\[ \t]*$")
INSTRUCTION = re.compile(r"\s*(?:ONBUILD\s+)?(FROM|COPY|ADD|RUN)\s+(.*)", re.I | re.S)
# What follows FROM: the image and the name of the stage.
BASE = re.compile(r"(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?\s*", re.I)
# The image in a flag, as in COPY --from=<image> and RUN --mount=type=bind,from=<image>.
SOURCE = {"COPY": re.compile(r"--from=(\S+)"), "RUN": re.compile(r"[=,]from=([^\s,]+)", re.I)}
IMAGE = re.compile(r"[\w./:@-]+")


def unpinned_image(dockerfile: str) -> str | None:
    """Why the Dockerfile is refused, or None when every image it takes has a version or digest. An
    earlier stage of the file and scratch are no images."""
    if control := CONTROL.search(dockerfile):
        return (
            f"it has the control character U+{ord(control[0]):04X}, which nobody sees in the file"
        )
    lines = [line.rstrip("\r") for line in dockerfile.removeprefix("\ufeff").split("\n")]
    for line in takewhile(COMMENT.match, lines):
        if DIRECTIVE.match(line):
            return f"{line.strip()}: remove this line, since it changes how Docker reads the file"
    stages: set[str] = set()
    for line in _instructions(lines):
        match = INSTRUCTION.fullmatch(line)
        if match is None:
            continue
        name, text, stage = match[1].upper(), match[2], None
        if name == "FROM":
            base = BASE.fullmatch(text)
            images, stage = [base[1] if base else text], base and base[2]
        elif "<<" in text:
            return f"{name} <<: put the lines of the here-document in a file of the plug-in instead"
        else:
            # Docker takes the quotes and backslashes out of a flag.
            flags = re.sub(r"[\"'\\]", "", text) if text.startswith("--") else ""
            images = SOURCE[name].findall(flags) if name in SOURCE else []
        for image in images:
            # Docker takes only a stage above the line. COPY can also name one by its number.
            if image.lower() in stages | {"scratch"} or (name == "COPY" and image.isdigit()):
                continue
            where = {"FROM": "FROM", "COPY": "COPY --from", "RUN": "RUN --mount from"}[name]
            if not IMAGE.fullmatch(image):
                return f"{where} {image}: write the image and its version in the line itself"
            try:
                check_image(image)
            except ManifestError as error:
                return f"{where} {image}: {error}"
        if name == "FROM":
            stages.add((stage or "").lower())
    return None if stages else "it has no FROM line"


def _instructions(lines: list[str]) -> Iterator[str]:
    """Each instruction on one line. Docker skips comments and blank lines, also between the lines
    of one instruction."""
    joined = ""
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        start = CONTINUED.sub("", line)
        joined += start
        if start == line:
            yield joined
            joined = ""
    yield joined
