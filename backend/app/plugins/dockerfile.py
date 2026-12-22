"""The images a Dockerfile takes from outside, so that a plug-in whose base image isn't pinned is
refused before anything is built (requirement N6)."""

import re

from app.runner.manifest import ManifestError, check_image

COMMENT = re.compile(r"^[^\S\n]*#.*\n?", re.M)
# A backslash at the end of a line continues it, unless another backslash comes before it.
CONTINUED = re.compile(r"(?<!\\)\\[ \t]*\r?\n")
# A FROM line with its image and stage name, or the image of a COPY --from.
TAKES = re.compile(
    r"^[^\S\n]*(?:FROM[^\S\n]+(?:--\S+[^\S\n]+)*(\S+)(?:[^\S\n]+AS[^\S\n]+(\S+))?[^\S\n]*$"
    r"|COPY[^\S\n]+(?:--\S+[^\S\n]+)*?--from=(\S+))",
    re.I | re.M,
)
IMAGE = re.compile(r"[\w./:@-]+")


def unpinned_image(dockerfile: str) -> str | None:
    """What is wrong with the first FROM or COPY --from whose image has no version or digest, or
    None when all of them have one. An earlier stage of the file and scratch are no images."""
    text = CONTINUED.sub("", COMMENT.sub("", dockerfile.removeprefix("\ufeff")))
    stages: set[str] = {"scratch"}
    for base, stage, source in TAKES.findall(text):
        instruction, image = ("FROM", base) if base else ("COPY --from", source)
        # Docker knows only the stages above the line. COPY can also name one by its number.
        known = image.lower() in stages or (not base and image.isdigit())
        stages.add(stage.lower())
        if known:
            continue
        if not IMAGE.fullmatch(image):
            return f"{instruction} {image}: write the image and its version in the line itself"
        try:
            check_image(image)
        except ManifestError as error:
            return f"{instruction} {image}: {error}"
    return None
