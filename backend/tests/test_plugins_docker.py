"""An uploaded plug-in built and run on a real Docker Engine (requirement N5): the small test
plug-in in tests/plugin_fixture, from its zip file to its findings, and removed again.

Skipped when Docker isn't running, or without SIEVE_TEST_DATABASE_URL. CI has both."""

import docker
import docker.errors
import pytest

from app.plugins.package import build_context
from app.runner import DockerEngine
from tests.test_plugins_package import FILES
from tests.test_plugins_upload import IMAGE, Sieve, clean

# COPY --chmod, as in the Dockerfiles of our own plug-ins, needs BuildKit.
DOCKERFILE = """
FROM busybox:1.37.0
COPY --chmod=755 run.sh /run.sh
USER 10001:10001
ENTRYPOINT ["/run.sh"]
"""


@pytest.fixture
def client():
    try:
        client = docker.from_env()
        client.ping()
    except Exception:
        pytest.skip("Docker is not running")
    before = set(images(client))
    yield client
    # An upload's image has the upload's ID in its name, so also what a failed test left is found.
    for image in set(images(client)) - before:
        if image == IMAGE or image.startswith("sieve-upload-"):
            client.images.remove(image, force=True)


def images(client) -> list[str]:
    return [tag for image in client.images.list() for tag in image.tags]


def test_an_uploaded_plugin_is_built_runs_with_the_runners_limits_and_is_removed(
    client, database, tmp_path
):
    checkout = tmp_path / "checkout"
    checkout.mkdir()
    # The fixture reads what to do from this file. probe writes down what the container may do.
    (checkout / "mode").write_text("probe\n", encoding="utf-8")
    (checkout / "app.py").write_text("print('hi')\n", encoding="utf-8")
    clean(database)
    sieve = Sieve(database, tmp_path, engine=DockerEngine(client), checkout=checkout)

    sieve.add_zip(FILES | {"Dockerfile": DOCKERFILE})
    sieve.work()
    upload = sieve.latest()
    assert upload["status"] == "added", upload
    assert sieve.image() in images(client)

    scan = sieve.scan(["fixture"])
    (run,) = scan["runs"]
    folder = sieve.data / "runs" / run["id"]
    assert run["status"] == "succeeded", (folder / "log").read_text(encoding="utf-8")
    assert run["image_digest"] == client.images.get(sieve.image()).id
    probe = (folder / "out" / "probe.txt").read_text(encoding="utf-8")
    for line in ("uid=10001 gid=10001", "src=read-only", "root=read-only", "routes=0"):
        assert line in probe
    assert "caps=CapEff:0000000000000000" in probe and "nonewprivs=NoNewPrivs:1" in probe
    (finding,) = sieve.api.get(f"/scans/{scan['id']}/findings").json()["items"]
    assert (finding["tool"], finding["rule_id"], finding["file"]) == (
        "fixture",
        "fixture.rule",
        "app.py",
    )

    sieve.api.post("/plugins/fixture/remove", json={})
    sieve.work()
    assert sieve.image() not in images(client)
    assert sieve.api.get(f"/scans/{scan['id']}").json()["finding_count"] == 1


@pytest.mark.parametrize("name", ["rules/ölçü.yml", f"rules/{'a' * 120}.yml"])
def test_a_first_file_with_an_unusual_name_doesnt_break_the_build(client, name):
    dockerfile = f'FROM busybox:1.37.0\nCOPY ["{name}", "/rule"]\n'.encode()
    context = build_context({name: b"rule", "Dockerfile": dockerfile})
    result = DockerEngine(client).build_image(context, IMAGE, 60)
    assert result.image_id, result.log


def test_a_dockerfile_that_fails_leaves_dockers_reason(client, database, tmp_path):
    clean(database)
    sieve = Sieve(database, tmp_path, engine=DockerEngine(client))
    sieve.add_zip(FILES | {"Dockerfile": "FROM busybox:1.37.0\nRUN echo no such tool; exit 3\n"})
    sieve.work()
    upload = sieve.latest()
    assert upload["status"] == "failed"
    assert upload["error"].startswith("the image can't be built: failed to")
    assert "exit code: 3" in upload["error"] and "no such tool" in upload["log"]
    assert IMAGE not in images(client)


def test_a_build_over_its_time_limit_is_stopped(client):
    context = {"Dockerfile": b"FROM busybox:1.37.0\nRUN echo started; sleep 300\n"}
    result = DockerEngine(client).build_image(build_context(context), IMAGE, 5)
    assert (result.image_id, result.timed_out) == (None, True)
    assert IMAGE not in images(client)
