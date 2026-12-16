"""The PoC check from the command line (docs/poc.md).

    python -m app.poc run app/poc/examples/juice-shop.json

runs the PoC of a file in the sandbox, against the local copy of the target the file names, and
prints the result and the log. With --out, it also writes them as JSON. It needs only Docker, no
database, so the PoCs in app/poc/examples can be checked on their own.
"""

import argparse
import json
import sys
import uuid
from dataclasses import asdict
from pathlib import Path

from app.poc.sandbox import DockerSandbox, SandboxError
from app.poc.targets import load_targets


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m app.poc")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="run the PoC of a file in the sandbox")
    run.add_argument("file", type=Path, help="a JSON file with target and poc")
    run.add_argument("--out", type=Path, help="write the result and the log here as JSON")
    args = parser.parse_args(argv)

    data = json.loads(args.file.read_text(encoding="utf-8"))
    targets = {target.name: target for target in load_targets()}
    target = targets.get(data.get("target"))
    if target is None:
        print(f"no target {data.get('target')!r} in targets.toml", file=sys.stderr)
        return 2
    try:
        sandbox = DockerSandbox.from_env()
    except SandboxError as error:
        print(error, file=sys.stderr)
        return 2
    result = sandbox.run(target, data["poc"], uuid.uuid4().hex[:12])
    print(result.log)
    print(f"{result.status}: {result.reason}")
    print(f"target image {result.target_image} ({result.target_image_id})")
    print(f"PoC image {result.runner_image} ({result.runner_image_id})")
    if args.out:
        record = asdict(result) | {"file": args.file.name, "finding": data.get("finding")}
        args.out.write_text(json.dumps(record, indent=2, default=str) + "\n", encoding="utf-8")
    return {"verified": 0, "not_verified": 1}.get(result.status, 2)


if __name__ == "__main__":
    sys.exit(main())
