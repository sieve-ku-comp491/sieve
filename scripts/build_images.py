"""Builds the images of the plug-ins and gets the ones of the PoC sandbox, which Docker Compose
doesn't do (plugins/README.md, docs/poc.md):

    python3 scripts/build_images.py

It needs Docker and Python 3.11 or later, and no packages. Docker skips what it has already."""

import re
import shlex
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POC = ROOT / "backend" / "app" / "poc"


def commands() -> list[list[str]]:
    build = ["docker", "build", "--quiet"]
    found = []
    for manifest in sorted(ROOT.glob("plugins/*/plugin.toml")):
        plugin = tomllib.loads(manifest.read_text(encoding="utf-8"))
        folder = manifest.parent.relative_to(ROOT).as_posix()
        if "build" in plugin:
            # Such a plug-in has a stage of its Dockerfile for each of its two images.
            found.append([*build, "--target", "build", "--tag", plugin["build"]["image"], folder])
            found.append([*build, "--target", "scan", "--tag", plugin["image"], folder])
        else:
            found.append([*build, "--tag", plugin["image"], folder])
    pull = ["docker", "pull", "--quiet"]
    for target in tomllib.loads((POC / "targets.toml").read_text(encoding="utf-8"))["target"]:
        own = "build" in target
        found.append(shlex.split(target["build"]) if own else [*pull, target["image"]])
    sandbox = (POC / "sandbox.py").read_text(encoding="utf-8")
    found.append([*pull, re.search(r'RUNNER_IMAGE = \(\s*"([^"]+)"', sandbox)[1]])
    return found


def main() -> None:
    for command in commands():
        print("+", shlex.join(command), flush=True)
        subprocess.run(command, check=True, cwd=ROOT)


if __name__ == "__main__":
    main()
