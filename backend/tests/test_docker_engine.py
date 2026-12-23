"""DockerEngine with a stub Docker client, so these tests need no Docker."""

import shlex
import shutil
import subprocess
from pathlib import Path
from types import SimpleNamespace

import docker.errors
import pytest

from app.runner import ContainerSpec, DockerEngine, EngineError
from app.runner.docker_engine import BUILD_LOG_BYTES, OOM_CHECK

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


class StubImages:
    """The images of an engine, by name, with their IDs."""

    def __init__(self, **ids: str) -> None:
        self.ids = {name.replace("_", ":"): image_id for name, image_id in ids.items()}

    def get(self, name: str) -> SimpleNamespace:
        if name not in self.ids:
            raise docker.errors.ImageNotFound(f"no image {name}")
        return SimpleNamespace(id=self.ids[name])

    def remove(self, name: str) -> None:
        del self.ids[name]


@pytest.fixture
def docker_command(tmp_path, monkeypatch):
    """Puts a docker command first in the PATH. It writes its arguments, environment and input to
    files in the folder this returns, and then runs the shell code it is given."""

    def install(code: str = "") -> Path:
        script = tmp_path / "bin" / "docker"
        script.parent.mkdir()
        script.write_text(
            f"""#!/bin/sh
cd {shlex.quote(str(tmp_path))}
echo "$*" > arguments; env > environment; cat > input
{code}
""",
            encoding="utf-8",
        )
        script.chmod(0o755)
        monkeypatch.setenv("PATH", f"{script.parent}:/usr/bin:/bin")
        return tmp_path

    return install


posix = pytest.mark.skipif(shutil.which("sh") is None, reason="needs a POSIX shell")


@posix
def test_an_image_is_built_from_the_tar_file_without_the_workers_environment(
    docker_command, monkeypatch
):
    folder = docker_command("echo building")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "a-secret")
    monkeypatch.setenv("DATABASE_URL", "postgresql://user:a-secret@db/sieve")
    monkeypatch.setenv("DOCKER_SOCKET", "/run/engine.sock")
    engine = DockerEngine(SimpleNamespace(images=StubImages(plugin_1="sha256:built")))

    result = engine.build_image(b"a tar file", "plugin:1", 30)

    assert (result.image_id, result.log) == ("sha256:built", "building\n")
    assert (folder / "input").read_bytes() == b"a tar file"
    assert (folder / "arguments").read_text().split() == [
        *("build", "--progress", "plain", "--tag", "plugin:1", "-")
    ]
    environment = (folder / "environment").read_text()
    assert "DOCKER_HOST=unix:///run/engine.sock" in environment
    assert "a-secret" not in environment


@posix
def test_a_build_that_fails_or_takes_too_long_has_no_image_and_keeps_the_end_of_its_output(
    docker_command,
):
    docker_command("seq 1 100000; echo 'ERROR: failed to solve: no such file'; exit 1")
    engine = DockerEngine(SimpleNamespace(images=StubImages(plugin_1="sha256:an older one")))
    result = engine.build_image(b"", "plugin:1", 30)
    assert (result.image_id, result.timed_out) == (None, False)
    assert result.log.endswith("\n100000\nERROR: failed to solve: no such file\n")
    assert len(result.log) <= BUILD_LOG_BYTES and result.log.split("\n")[0].isdigit()


@posix
def test_a_build_over_its_time_limit_is_stopped(docker_command):
    docker_command("echo started; exec sleep 60")
    result = DockerEngine(SimpleNamespace()).build_image(b"", "plugin:1", 1)
    assert (result.image_id, result.timed_out, result.log) == (None, True, "started\n")


def test_without_the_docker_command_a_build_is_an_engine_error(tmp_path, monkeypatch):
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(EngineError, match="can't run docker build"):
        DockerEngine(SimpleNamespace()).build_image(b"", "plugin:1", 1)


def test_an_image_is_removed_only_while_its_name_belongs_to_it():
    images = StubImages(plugin_1="sha256:mine", plugin_2="sha256:built by hand since")
    engine = DockerEngine(SimpleNamespace(images=images))
    assert engine.remove_image("plugin:1", "sha256:mine") is True
    assert engine.remove_image("plugin:1", "sha256:mine") is False
    assert engine.remove_image("plugin:2", "sha256:mine") is False
    assert list(images.ids) == ["plugin:2"]
