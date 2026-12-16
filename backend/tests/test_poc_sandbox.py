"""DockerSandbox with a stub Docker client, so these tests need no Docker: the flags of both
containers, the time limit, errors in the middle of a check, a network that isn't safe, and the
removal of what a check left behind."""

import json
from datetime import UTC, datetime

import docker.errors
import pytest
import requests.exceptions

from app.poc import sandbox as sandbox_module
from app.poc.sandbox import LABEL, RUNNER_IMAGE, DockerSandbox
from app.poc.sandbox_runner import RESULT_PREFIX
from app.poc.targets import Target
from app.worker import Worker

POC = {
    "requests": [{"method": "GET", "path": "/"}],
    "success": {"body_contains": "ok"},
}
INTERNAL = {
    "Driver": "bridge",
    "Internal": True,
    "EnableIPv6": False,
    "Options": {"com.docker.network.bridge.inhibit_ipv4": "true"},
}
TARGET = Target(
    name="lab",
    repo_url="https://github.com/example/lab",
    commit="a" * 40,
    paths=("",),
    image="example/lab:1@sha256:" + "b" * 64,
    port=5012,
    ready_seconds=60,
    user="65534:65534",
    read_only=True,
    tmpfs=("/tmp",),
)


def result_line(verified: bool) -> bytes:
    return (RESULT_PREFIX + json.dumps({"verified": verified, "reason": "r"}) + "\n").encode()


class StubContainer:
    def __init__(self, client, arguments):
        self.client = client
        self.arguments = arguments
        self.id = f"c{len(client.created)}"
        self.labels = arguments.get("labels", {})
        self.killed = False
        self.removed = False

    @property
    def role(self) -> str:
        return self.labels.get("sieve.poc_role", "")

    def start(self):
        network = self.client.network_named(
            self.arguments.get("network") or self.arguments.get("network_mode")
        )
        if network is not None:
            network.containers.append(self)
            if self.role == "target":
                network.containers.extend(self.client.also_on_network)

    def wait(self, timeout):
        return self.client.wait(self, timeout)

    def logs(self, **kwargs):
        return self.client.poc_log if self.role == "poc" else b"target says hello\n"

    def kill(self):
        self.killed = True

    def remove(self, force=False):
        self.removed = True


class StubNetwork:
    def __init__(self, name, attrs, labels):
        self.name = name
        self.attrs = attrs
        self.labels = labels
        self.containers = []
        self.removed = False

    def reload(self):
        pass

    def remove(self):
        self.removed = True


def matches(labels: dict, selector: str) -> bool:
    key, _, value = selector.partition("=")
    return key in labels and (not value or labels[key] == value)


class StubClient:
    """Records what the sandbox creates. poc_log and exit_code are what the PoC container
    prints and ends with, and fail_on names a call that raises a Docker error."""

    def __init__(self, network_attrs=INTERNAL, poc_log=b"", exit_code=0, fail_on=None):
        self.network_attrs = network_attrs
        self.poc_log = poc_log
        self.exit_code = exit_code
        self.fail_on = fail_on
        self.also_on_network = []
        self.created: list[StubContainer] = []
        self.networks_made: list[StubNetwork] = []
        self.images = self
        self.networks = StubNetworks(self)
        self.containers = StubContainers(self)
        self.api = self

    def get(self, image):
        return type("Image", (), {"id": f"sha256:{image.split(':')[0]}"})()

    def create_endpoint_config(self, aliases):
        return {"Aliases": aliases}

    def network_named(self, name):
        return next((n for n in self.networks_made if n.name == name), None)

    def wait(self, container, timeout):
        return {"StatusCode": self.exit_code}


class StubNetworks:
    def __init__(self, client):
        self.client = client

    def create(self, name, **kwargs):
        network = StubNetwork(name, dict(self.client.network_attrs), kwargs["labels"])
        self.client.networks_made.append(network)
        return network

    def get(self, name):
        return self.client.network_named(name)

    def list(self, filters):
        return [
            n
            for n in self.client.networks_made
            if not n.removed and matches(n.labels, filters["label"])
        ]


class StubContainers:
    def __init__(self, client):
        self.client = client

    def create(self, **arguments):
        role = arguments.get("labels", {}).get("sieve.poc_role")
        if self.client.fail_on == f"create {role}":
            raise docker.errors.APIError(f"can't create the {role} container")
        container = StubContainer(self.client, arguments)
        self.client.created.append(container)
        return container

    def list(self, all, filters):
        return [
            c for c in self.client.created if not c.removed and matches(c.labels, filters["label"])
        ]


def run(client: StubClient) -> object:
    sandbox = DockerSandbox(client, now=lambda: datetime(2026, 12, 3, tzinfo=UTC))
    return sandbox.run(TARGET, POC, "check1")


def everything_removed(client: StubClient) -> bool:
    return all(c.removed for c in client.created) and all(n.removed for n in client.networks_made)


def test_a_verified_check_runs_both_containers_hardened_and_removes_them():
    client = StubClient(poc_log=b"request 1\n" + result_line(True), exit_code=0)
    result = run(client)
    assert result.status == "verified", result.reason
    assert "target says hello" in result.log
    target, poc = client.created
    assert target.arguments["network"] == "sieve-poc-check1"
    assert target.arguments["networking_config"]["sieve-poc-check1"] == {"Aliases": ["target"]}
    assert (target.arguments["user"], target.arguments["read_only"]) == ("65534:65534", True)
    assert target.arguments["tmpfs"] == {"/tmp": ""}
    assert target.arguments["cap_drop"] == ["ALL"]
    assert "ports" not in target.arguments
    assert poc.arguments["image"] == RUNNER_IMAGE
    assert poc.arguments["network_mode"] == "sieve-poc-check1"
    assert (poc.arguments["user"], poc.arguments["read_only"]) == ("65534:65534", True)
    assert poc.arguments["cap_drop"] == ["ALL"]
    assert poc.arguments["security_opt"] == ["no-new-privileges"]
    assert poc.arguments["mounts"] == []
    assert set(poc.arguments["environment"]) == {
        "SIEVE_POC",
        "SIEVE_TARGET",
        "SIEVE_READY_PATH",
        "SIEVE_READY_SECONDS",
        "SIEVE_POC_NONCE",
        "HOME",
    }
    assert everything_removed(client)


def test_a_poc_whose_result_and_exit_code_disagree_is_an_error():
    client = StubClient(poc_log=result_line(True), exit_code=1)
    assert run(client).status == "error"
    client = StubClient(poc_log=b"no result line\n", exit_code=0)
    assert "no result" in run(client).reason


def test_a_poc_that_runs_past_the_time_limit_is_killed(monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(sandbox_module.time, "monotonic", lambda: clock[0])

    class Slow(StubClient):
        def wait(self, container, timeout):
            clock[0] += timeout
            raise requests.exceptions.ReadTimeout("read timed out")

    client = Slow()
    result = run(client)
    assert result.status == "error"
    assert result.reason == "the PoC didn't end within 180 s"
    poc = client.created[1]
    assert poc.killed
    assert everything_removed(client)


def test_a_lost_connection_long_before_the_limit_is_not_a_timeout():
    class Gone(StubClient):
        def wait(self, container, timeout):
            raise requests.exceptions.ConnectionError("engine went away")

    client = Gone()
    result = run(client)
    assert result.status == "error"
    assert result.reason.startswith("the sandbox failed: engine went away")
    assert not client.created[1].killed
    assert everything_removed(client)


def test_a_docker_error_in_the_middle_of_a_check_removes_the_target_and_the_network():
    client = StubClient(fail_on="create poc")
    result = run(client)
    assert result.status == "error"
    assert "can't create the poc container" in result.reason
    assert [c.role for c in client.created] == ["target"]
    assert everything_removed(client)


def test_a_second_container_on_the_network_stops_the_check_before_the_poc_starts():
    client = StubClient(poc_log=result_line(True))
    client.also_on_network = [type("Other", (), {"id": "other"})()]
    result = run(client)
    assert result.status == "error"
    assert result.reason == "the network sieve-poc-check1 holds other containers than the target"
    assert [c.role for c in client.created] == ["target"]
    assert everything_removed(client)


@pytest.mark.parametrize(
    "changes",
    [
        pytest.param({"Internal": False}, id="route out"),
        pytest.param({"Options": {}}, id="host address on the bridge"),
    ],
)
def test_a_network_that_can_reach_out_runs_nothing(changes):
    client = StubClient(network_attrs=INTERNAL | changes, poc_log=result_line(True))
    result = run(client)
    assert result.status == "error"
    assert result.reason == "the network sieve-poc-check1 is not internal, nothing was run"
    assert client.created == []
    assert everything_removed(client)


def test_a_network_that_cant_be_made_is_an_error():
    client = StubClient()

    def refuse(name, **kwargs):
        raise docker.errors.APIError("all predefined address pools have been fully subnetted")

    client.networks.create = refuse
    result = run(client)
    assert result.status == "error"
    assert "can't create the sandbox network" in result.reason


class StubQueue:
    def recover_interrupted(self):
        return []


def test_the_worker_removes_what_interrupted_checks_left_when_it_starts():
    client = StubClient()
    for check_id in ("old1", "old2"):
        network = client.networks.create(f"sieve-poc-{check_id}", labels={LABEL: check_id})
        client.containers.create(labels={LABEL: check_id, "sieve.poc_role": "target"})
    unrelated = client.containers.create(labels={"sieve.scan_id": "s1"})
    Worker(StubQueue(), None, None, sandbox=DockerSandbox(client)).recover()
    assert all(c.removed for c in client.created if c is not unrelated)
    assert all(n.removed for n in client.networks_made)
    assert not unrelated.removed
    assert network.removed
