"""The sandbox that runs a PoC against a local Docker copy of the target (docs/poc.md).

Each check gets a Docker network of its own, internal and with no address of the host on its
bridge, so nothing on it can reach the internet, the host or another container of Sieve. Two
containers join it: the target, from its pinned image, under the alias "target", and the PoC
container, which runs app/poc/sandbox_runner.py in a pinned Python image with the flags of an
analyzer container (docs/interfaces.md): read-only, a user that is not root, no capabilities,
no new privileges and small limits. Before the PoC starts, the sandbox checks that the network
is internal and that the target is the only other container on it. Both containers and the
network are removed when the check ends, whatever its result.
"""

import json
import os
import secrets
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol

import docker
import docker.errors
import requests.exceptions

from app.poc import sandbox_runner
from app.poc.targets import Target
from app.runner.docker_engine import DockerEngine, create_arguments
from app.runner.engine import ContainerSpec

# python:3.14-alpine, the image the PoC container runs the runner script in.
RUNNER_IMAGE = (
    "python:3.14-alpine@sha256:5862d971d1f0ae26b258cefa4e893556b1d3aba81bd2ff30888704ad378bab67"
)
RUNNER_SOURCE = Path(sandbox_runner.__file__)
LABEL = "sieve.poc_check"
INHIBIT_IPV4 = "com.docker.network.bridge.inhibit_ipv4"
# How long the PoC's requests get after the target is ready.
REQUESTS_SECONDS = 120
TARGET_LOG_LINES = 100
MAX_LOG_CHARS = 200_000


class SandboxError(Exception):
    """The sandbox can't run the check, such as when an image is missing."""


@dataclass(frozen=True)
class SandboxResult:
    """How one run of a PoC ended. status is verified, not_verified or error: error when the
    PoC couldn't run to its end, so it says nothing about the finding."""

    status: str
    reason: str
    log: str
    target: str
    target_image: str
    target_image_id: str | None
    runner_image: str
    runner_image_id: str | None
    started_at: datetime
    finished_at: datetime


class Sandbox(Protocol):
    def run(self, target: Target, poc: dict, check_id: str) -> SandboxResult:
        """Runs the PoC against a fresh copy of the target and removes everything it started."""
        ...


class DockerSandbox:
    def __init__(
        self,
        client: docker.DockerClient,
        runner_image: str = RUNNER_IMAGE,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        nonce: Callable[[], str] = lambda: secrets.token_hex(8),
    ):
        self._client = client
        self.runner_image = runner_image
        self.now = now
        self.nonce = nonce

    @classmethod
    def from_env(cls) -> "DockerSandbox":
        """The host's Docker Engine, reached as the runner reaches it (DOCKER_SOCKET)."""
        socket = os.environ.get("DOCKER_SOCKET", "").strip()
        try:
            client = (
                docker.DockerClient(base_url=f"unix://{socket}") if socket else docker.from_env()
            )
        except docker.errors.DockerException as error:
            raise SandboxError(f"can't reach the Docker Engine: {error}") from None
        return cls(client)

    def run(self, target: Target, poc: dict, check_id: str) -> SandboxResult:
        started = self.now()
        ids: dict[str, str | None] = {"target": None, "runner": None}

        def ended(status: str, reason: str, log: str = "") -> SandboxResult:
            return SandboxResult(
                status=status,
                reason=reason,
                log=log[-MAX_LOG_CHARS:],
                target=target.name,
                target_image=target.image,
                target_image_id=ids["target"],
                runner_image=self.runner_image,
                runner_image_id=ids["runner"],
                started_at=started,
                finished_at=self.now(),
            )

        problems = sandbox_runner.validate(poc)
        if problems:
            return ended("error", "the PoC can't run: " + "; ".join(problems))
        try:
            ids["target"] = self._image_id(target.image, target.build)
            ids["runner"] = self._image_id(self.runner_image, None)
        except SandboxError as error:
            return ended("error", str(error))

        name = f"sieve-poc-{check_id}"
        try:
            network = self._client.networks.create(
                name,
                driver="bridge",
                internal=True,
                options={INHIBIT_IPV4: "true"},
                labels={LABEL: check_id},
            )
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            return ended("error", f"can't create the sandbox network: {error}")
        target_log = ""
        try:
            if not DockerEngine(self._client).network_is_internal(name):
                return ended("error", f"the network {name} is not internal, nothing was run")
            container = self._client.containers.create(**self._target_arguments(target, name))
            container.start()
            alone = self._only_target_on(network, container.id)
            if alone is not None:
                return ended("error", alone)
            status, reason, log = self._run_poc(target, poc, name, check_id)
            target_log = _tail(container)
            return ended(status, reason, _with_target_log(log, target_log))
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            return ended("error", f"the sandbox failed: {error}")
        finally:
            self.remove(check_id)

    def remove(self, check_id: str | None = None) -> None:
        """Removes the containers and the network of one check, or of every check when check_id
        is None, as after the worker was stopped in the middle of one."""
        selector = LABEL if check_id is None else f"{LABEL}={check_id}"
        with suppress(docker.errors.DockerException, requests.exceptions.RequestException):
            for container in self._client.containers.list(all=True, filters={"label": selector}):
                with suppress(docker.errors.NotFound):
                    container.remove(force=True)
        with suppress(docker.errors.DockerException, requests.exceptions.RequestException):
            for network in self._client.networks.list(filters={"label": selector}):
                with suppress(docker.errors.NotFound):
                    network.remove()

    # ----------------------------------------------------------------------------------------

    def _image_id(self, image: str, build: str | None) -> str:
        try:
            return self._client.images.get(image).id
        except docker.errors.ImageNotFound:
            how = f"build it with {build}" if build else f"pull it with docker pull {image}"
            raise SandboxError(f"the image {image} is not on this machine, {how}") from None
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            raise SandboxError(f"can't reach the Docker Engine: {error}") from None

    def _target_arguments(self, target: Target, network: str) -> dict:
        check_id = network.removeprefix("sieve-poc-")
        command = {"command": list(target.command)} if target.command else {}
        return command | {
            "image": target.image,
            "name": f"{network}-target",
            "network": network,
            "networking_config": {
                network: self._client.api.create_endpoint_config(aliases=["target"])
            },
            "user": target.user,
            "read_only": target.read_only,
            "tmpfs": {path: "" for path in target.tmpfs},
            "cap_drop": ["ALL"],
            "security_opt": ["no-new-privileges"],
            "mem_limit": "2g",
            "nano_cpus": 2_000_000_000,
            "pids_limit": 1024,
            "labels": {LABEL: check_id, "sieve.poc_role": "target"},
            "detach": True,
        }

    def _only_target_on(self, network, target_id: str) -> str | None:
        """Why the PoC can't start on the network: it has to hold the target and nothing else."""
        network.reload()
        members = {container.id for container in network.containers}
        if members != {target_id}:
            return f"the network {network.name} holds other containers than the target"
        return None

    def _run_poc(
        self, target: Target, poc: dict, network: str, check_id: str
    ) -> tuple[str, str, str]:
        spec = ContainerSpec(
            image=self.runner_image,
            network=network,
            user="65534:65534",
            mounts=(),
            env={
                "SIEVE_POC": json.dumps(poc),
                "SIEVE_TARGET": target.base_url,
                "SIEVE_READY_PATH": target.ready_path,
                "SIEVE_READY_SECONDS": str(target.ready_seconds),
                "SIEVE_POC_NONCE": self.nonce(),
                "HOME": "/tmp",
            },
            labels={LABEL: check_id, "sieve.poc_role": "poc"},
            memory="256m",
            cpus=1.0,
            pids_limit=64,
        )
        arguments = create_arguments(spec) | {
            "name": f"{network}-poc",
            "command": ["python", "-I", "-c", RUNNER_SOURCE.read_text(encoding="utf-8")],
        }
        container = self._client.containers.create(**arguments)
        container.start()
        timeout = target.ready_seconds + REQUESTS_SECONDS
        started = time.monotonic()
        try:
            exit_code = container.wait(timeout=timeout)["StatusCode"]
        except requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError:
            if time.monotonic() - started < timeout - 1:
                raise
            with suppress(docker.errors.DockerException):
                container.kill()
            return "error", f"the PoC didn't end within {timeout} s", _logs(container)
        log = _logs(container)
        verified, reason = _result(log)
        if verified is None:
            return "error", f"the PoC container ended with {exit_code} and no result", log
        if exit_code == 0 and verified:
            return "verified", reason, log
        if exit_code == 1 and not verified:
            return "not_verified", reason, log
        return "error", reason, log


def _result(log: str) -> tuple[bool | None, str]:
    """The verdict on the runner's last result line, or None when it wrote none."""
    for line in reversed(log.splitlines()):
        if line.startswith(sandbox_runner.RESULT_PREFIX):
            try:
                result = json.loads(line.removeprefix(sandbox_runner.RESULT_PREFIX))
                return bool(result["verified"]), str(result["reason"])
            except ValueError, KeyError, TypeError:
                return None, ""
    return None, ""


def _logs(container) -> str:
    return container.logs(stdout=True, stderr=True).decode("utf-8", errors="replace")


def _tail(container) -> str:
    with suppress(docker.errors.DockerException, requests.exceptions.RequestException):
        return container.logs(tail=TARGET_LOG_LINES).decode("utf-8", errors="replace")
    return ""


def _with_target_log(log: str, target_log: str) -> str:
    if not target_log.strip():
        return log
    return f"{log.rstrip()}\n\n--- target, last {TARGET_LOG_LINES} lines ---\n{target_log}"
