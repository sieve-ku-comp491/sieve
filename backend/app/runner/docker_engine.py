"""Runs plug-in containers on the host's Docker Engine through the Docker SDK.

The worker reaches the engine through the socket in DOCKER_SOCKET (docs/architecture.md). Without
that setting, the SDK's own defaults apply, which also covers Docker Desktop on Windows.
"""

import os
import time
from contextlib import suppress

import docker
import docker.errors
import docker.types
import requests.exceptions

from app.runner.engine import ContainerEngine, ContainerResult, ContainerSpec, EngineError, Mount

MAX_LOG_BYTES = 5 * 1024 * 1024
# How long a container that failed gets for Docker's OOMKilled flag to arrive.
OOM_FLAG_WAIT_SECONDS = 2.0
# The exit codes of a plug-in that finished: results written, or nothing to scan
# (docs/interfaces.md, Exit codes).
FINISHED_EXIT_CODES = (0, 3)
# 128 + SIGKILL, the signal the kernel kills with at the memory limit.
KILLED_EXIT_CODE = 137
# The shell every container starts with. It runs the image's own entry point, given as its
# arguments, then reads memory.events, where the kernel counts the processes of the container it
# killed at the memory limit. The kernel counts a kill before it sends the signal, so the count
# already includes any process that died before the entry point ended.
OOM_CHECK = """\
"$@"
status=$?
if [ -r /sys/fs/cgroup/memory.events ]; then
  while read -r key count; do
    if [ "$key" = oom_kill ] && [ "$count" != 0 ]; then
      status=137
    fi
  done < /sys/fs/cgroup/memory.events
fi
exit "$status"
"""


class DockerEngine(ContainerEngine):
    def __init__(
        self,
        client: docker.DockerClient,
        max_log_bytes: int = MAX_LOG_BYTES,
        oom_flag_wait_seconds: float = OOM_FLAG_WAIT_SECONDS,
    ):
        self._client = client
        self._max_log_bytes = max_log_bytes
        self._oom_flag_wait_seconds = oom_flag_wait_seconds

    @classmethod
    def from_env(cls) -> "DockerEngine":
        socket = os.environ.get("DOCKER_SOCKET", "").strip()
        try:
            if socket:
                client = docker.DockerClient(base_url=f"unix://{socket}")
            else:
                client = docker.from_env()
        except docker.errors.DockerException as error:
            raise EngineError(f"can't reach the Docker Engine: {error}") from None
        return cls(client)

    def image_digest(self, image: str) -> str:
        try:
            return self._client.images.get(image).id
        except docker.errors.ImageNotFound:
            raise EngineError(f"the image {image} is not on this machine, build it first") from None
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            raise EngineError(f"can't reach the Docker Engine: {error}") from None

    def network_is_internal(self, name: str) -> bool:
        try:
            network = self._client.networks.get(name)
        except docker.errors.NotFound:
            raise EngineError(f"the network {name} doesn't exist") from None
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            raise EngineError(f"can't reach the Docker Engine: {error}") from None
        attrs = network.attrs
        # Without inhibit_ipv4 the bridge's gateway address belongs to the host, and a container on
        # the network can connect through it to services on the host (docs/interfaces.md).
        return (
            bool(attrs.get("Internal"))
            and attrs.get("Driver") == "bridge"
            and (attrs.get("Options") or {}).get("com.docker.network.bridge.inhibit_ipv4") == "true"
            and not attrs.get("EnableIPv6")
        )

    def remove_labeled(self, label: str, value: str) -> None:
        containers = self._client.containers.list(all=True, filters={"label": f"{label}={value}"})
        for container in containers:
            with suppress(docker.errors.NotFound):
                container.remove(force=True)

    def run(self, spec: ContainerSpec, timeout_seconds: float) -> ContainerResult:
        try:
            config = self._client.images.get(spec.image).attrs["Config"]
            command = (config.get("Entrypoint") or []) + (config.get("Cmd") or [])
            container = self._client.containers.create(**create_arguments(spec, command))
        except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
            return ContainerResult(
                None, start_failed=True, log=f"can't create the container: {error}"
            )
        try:
            try:
                container.start()
            except (docker.errors.DockerException, requests.exceptions.RequestException) as error:
                return ContainerResult(
                    None, start_failed=True, log=f"can't start the container: {error}"
                )

            started = time.monotonic()
            try:
                exit_code = container.wait(timeout=max(timeout_seconds, 1))["StatusCode"]
                timed_out = False
            except requests.exceptions.ReadTimeout, requests.exceptions.ConnectionError:
                # The SDK raises one of these when the wait itself times out. A connection error
                # long before the limit means the engine went away, which is not a timeout.
                if time.monotonic() - started < timeout_seconds - 1:
                    raise EngineError("lost the connection to the Docker Engine") from None
                exit_code, timed_out = None, True
                with suppress(docker.errors.DockerException):
                    container.kill()

            container.reload()
            out_of_memory = not timed_out and self._out_of_memory(container, exit_code)
            return ContainerResult(
                exit_code=exit_code,
                timed_out=timed_out,
                out_of_memory=out_of_memory,
                log=self._read_log(container),
            )
        finally:
            with suppress(docker.errors.DockerException, requests.exceptions.RequestException):
                container.remove(force=True)

    def _out_of_memory(self, container, exit_code: int | None) -> bool:
        """Whether the kernel killed a process of the container at its memory limit.

        The container then exits with 137: OOM_CHECK exits with it after any such kill, and so
        does the container when the kernel kills OOM_CHECK itself. Nothing in the container can
        send SIGKILL to its first process, and the runner sends it only at the time limit.

        Docker's OOMKilled flag covers hosts without cgroup v2's memory.events. Docker sets it
        when containerd's OOM event reaches it, which can be after the exit event that ended the
        wait, or never, when the container's cgroup is removed before containerd reads the count
        (containerd issue 8893). So a container that failed gets a short while for the flag.
        """
        if exit_code == KILLED_EXIT_CODE:
            return True
        wait = 0.0 if exit_code in FINISHED_EXIT_CODES else self._oom_flag_wait_seconds
        deadline = time.monotonic() + wait
        while not container.attrs["State"].get("OOMKilled"):
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.1)
            container.reload()
        return True

    def _read_log(self, container) -> str:
        """The container's output and errors, cut at max_log_bytes."""
        chunks: list[bytes] = []
        size = 0
        for chunk in container.logs(stdout=True, stderr=True, stream=True, follow=False):
            chunks.append(chunk)
            size += len(chunk)
            if size >= self._max_log_bytes:
                break
        text = b"".join(chunks)[: self._max_log_bytes].decode("utf-8", errors="replace")
        if size >= self._max_log_bytes:
            text += f"\n[output cut at {self._max_log_bytes} bytes]\n"
        return text


def create_arguments(spec: ContainerSpec, command: list[str]) -> dict:
    """The Docker SDK arguments for a spec: the docker run flags in docs/interfaces.md. `command`
    is the image's own entry point and command, which run under OOM_CHECK."""
    return {
        "image": spec.image,
        "entrypoint": ["/bin/sh", "-c", OOM_CHECK, "oom-check"],
        "command": command,
        "network_mode": spec.network,
        "user": spec.user,
        "read_only": spec.read_only,
        "tmpfs": {path: "" for path in spec.tmpfs},
        "cap_drop": list(spec.cap_drop),
        "security_opt": ["no-new-privileges"] if spec.no_new_privileges else [],
        "mem_limit": spec.memory,
        "nano_cpus": int(spec.cpus * 1_000_000_000),
        "pids_limit": spec.pids_limit,
        "sysctls": dict(spec.sysctls),
        "environment": dict(spec.env),
        "labels": dict(spec.labels),
        "mounts": [docker_mount(mount) for mount in spec.mounts],
        "detach": True,
    }


def docker_mount(mount: Mount) -> docker.types.Mount:
    if mount.host_path is not None:
        return docker.types.Mount(
            mount.target, mount.host_path, type="bind", read_only=mount.read_only
        )
    # A subpath of the data volume must not get the image's files copied into it. A whole
    # volume, the Maven cache, gets the owner of the image's folder the first time.
    return docker.types.Mount(
        mount.target,
        mount.volume,
        type="volume",
        read_only=mount.read_only,
        subpath=mount.subpath,
        no_copy=mount.subpath is not None,
    )
