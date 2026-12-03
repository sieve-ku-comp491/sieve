"""DockerEngine with a stub Docker client, so these tests need no Docker."""

import shlex
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import docker.errors
import pytest

from app.runner import ContainerSpec, DockerEngine, EngineError
from app.runner.docker_engine import OOM_CHECK

BUILD_NETWORK = {
    "Driver": "bridge",
    "Internal": True,
    "EnableIPv6": False,
    "Options": {"com.docker.network.bridge.inhibit_ipv4": "true"},
}


class StubNetworks:
    def __init__(self, attrs: dict | None) -> None:
        self.attrs = attrs

    def get(self, name: str) -> SimpleNamespace:
        if self.attrs is None:
            raise docker.errors.NotFound(f"network {name} not found")
        return SimpleNamespace(attrs=self.attrs)


def network_is_internal(attrs: dict | None) -> bool:
    client = SimpleNamespace(networks=StubNetworks(attrs))
    return DockerEngine(client).network_is_internal("sieve-build")


def test_the_build_network_as_compose_makes_it_is_accepted():
    assert network_is_internal(BUILD_NETWORK)


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"Internal": False}, id="route out"),
        pytest.param({"Options": {}}, id="host address on the bridge"),
        pytest.param({"Options": None}, id="no options"),
        pytest.param(
            {"Options": {"com.docker.network.bridge.inhibit_ipv4": "false"}},
            id="inhibit_ipv4 false",
        ),
        pytest.param({"EnableIPv6": True}, id="ipv6"),
        pytest.param({"Driver": "macvlan"}, id="not a bridge"),
    ],
)
def test_a_network_that_can_reach_out_or_the_host_is_refused(changes):
    assert not network_is_internal(BUILD_NETWORK | changes)


def test_a_missing_network_is_an_engine_error():
    with pytest.raises(EngineError, match="the network sieve-build doesn't exist"):
        network_is_internal(None)


class StubContainer:
    """A container whose OOMKilled flag appears after a number of reloads, the way Docker sets it
    when containerd's OOM event arrives after the exit."""

    def __init__(self, reloads_until_flag: int | None) -> None:
        self.reloads_until_flag = reloads_until_flag
        self.reloads = 0
        self.attrs = {"State": {"OOMKilled": reloads_until_flag == 0}}

    def reload(self) -> None:
        self.reloads += 1
        if self.reloads_until_flag is not None and self.reloads >= self.reloads_until_flag:
            self.attrs["State"]["OOMKilled"] = True


def out_of_memory(container: StubContainer, exit_code: int, wait: float = 2.0) -> bool:
    engine = DockerEngine(SimpleNamespace(), oom_flag_wait_seconds=wait)
    return engine._out_of_memory(container, exit_code)


def test_a_failed_container_waits_for_a_late_oom_flag():
    container = StubContainer(reloads_until_flag=3)
    assert out_of_memory(container, exit_code=1)
    assert container.reloads == 3


def test_a_failed_container_without_the_flag_waits_only_so_long():
    container = StubContainer(reloads_until_flag=None)
    assert not out_of_memory(container, exit_code=1, wait=0.3)
    assert 1 <= container.reloads <= 4


@pytest.mark.parametrize("exit_code", [0, 3])
def test_a_finished_plugin_doesnt_wait(exit_code):
    late = StubContainer(reloads_until_flag=1)
    assert not out_of_memory(late, exit_code)
    assert late.reloads == 0
    assert out_of_memory(StubContainer(reloads_until_flag=0), exit_code)


def test_exit_code_137_is_out_of_memory_without_the_flag():
    container = StubContainer(reloads_until_flag=None)
    assert out_of_memory(container, exit_code=137)
    assert container.reloads == 0


class StubClient:
    """Records the arguments of the container it is asked to create, and creates none."""

    def __init__(self, config: dict) -> None:
        self.images = SimpleNamespace(get=lambda image: SimpleNamespace(attrs={"Config": config}))
        self.containers = SimpleNamespace(create=self.create)
        self.created: dict = {}

    def create(self, **arguments) -> None:
        self.created = arguments
        raise docker.errors.APIError("not in this test")


@pytest.mark.parametrize(
    ("config", "command"),
    [
        ({"Entrypoint": ["/opt/sieve/run.sh"], "Cmd": None}, ["/opt/sieve/run.sh"]),
        ({"Entrypoint": ["/run.sh"], "Cmd": ["--fast"]}, ["/run.sh", "--fast"]),
        ({"Entrypoint": None, "Cmd": ["sh"]}, ["sh"]),
    ],
)
def test_the_image_entry_point_runs_under_the_oom_check(config, command):
    client = StubClient(config)
    spec = ContainerSpec(
        image="sieve-plugin-x:1", network="none", user="10001:10001", mounts=(), env={}, labels={}
    )
    assert DockerEngine(client).run(spec, timeout_seconds=60).start_failed
    assert client.created["entrypoint"] == ["/bin/sh", "-c", OOM_CHECK, "oom-check"]
    assert client.created["command"] == command


MEMORY_EVENTS = "low 0\nhigh 0\nmax 40\noom 1\noom_kill {kills}\noom_group_kill 0\n"


def oom_check(events_file: Path, *command: str) -> int:
    """Runs OOM_CHECK with this machine's sh, with events_file as the container's memory.events."""
    script = OOM_CHECK.replace("/sys/fs/cgroup/memory.events", shlex.quote(str(events_file)))
    return subprocess.run(["sh", "-c", script, "oom-check", *command], check=False).returncode


needs_sh = pytest.mark.skipif(shutil.which("sh") is None, reason="no sh on this machine")


@needs_sh
@pytest.mark.parametrize(
    ("kills", "exit_code", "expected"),
    [(0, 0, 0), (0, 3, 3), (0, 1, 1), (1, 1, 137), (2, 0, 137), (1, 137, 137)],
)
def test_the_oom_check_exits_with_137_after_an_oom_kill(tmp_path, kills, exit_code, expected):
    events = tmp_path / "memory.events"
    events.write_text(MEMORY_EVENTS.format(kills=kills))
    assert oom_check(events, "sh", "-c", f"exit {exit_code}") == expected


@needs_sh
def test_the_oom_check_without_memory_events_keeps_the_exit_code(tmp_path):
    assert oom_check(tmp_path / "missing", "sh", "-c", "exit 2") == 2


@needs_sh
def test_the_oom_check_passes_the_arguments_on(tmp_path):
    events = tmp_path / "memory.events"
    events.write_text(MEMORY_EVENTS.format(kills=0))
    out = tmp_path / "arguments"
    oom_check(events, "sh", "-c", 'printf "%s\\n" "$@" > "$0"', str(out), "two words", "*")
    assert out.read_text() == "two words\n*\n"
