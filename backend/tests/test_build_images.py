"""scripts/build_images.py: it has to get every image that a scan or a PoC check runs."""

import runpy
from pathlib import Path

from app.poc.sandbox import RUNNER_IMAGE
from app.poc.targets import load_targets
from app.runner.manifest import PluginRegistry

ROOT = Path(__file__).resolve().parents[2]


def test_every_image_is_built_or_pulled_once():
    needed = [target.image for target in load_targets()] + [RUNNER_IMAGE]
    for plugin in PluginRegistry.load(ROOT / "plugins").all():
        needed += [plugin.image] + ([plugin.build.image] if plugin.build else [])

    commands = runpy.run_path(str(ROOT / "scripts" / "build_images.py"))["commands"]()

    got = [word for command in commands for word in command if word in needed]
    assert sorted(got) == sorted(needed)
    assert all(command[:2] in (["docker", "build"], ["docker", "pull"]) for command in commands)
