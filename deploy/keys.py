"""Puts Sieve's secrets into AWS Parameter Store, encrypted, where its instance reads them
(docs/deployment.md). Run it on the machine whose .env has the LLM API keys, with the AWS profile
and region of the stack:

    AWS_PROFILE=<profile> AWS_REGION=eu-central-1 python3 deploy/keys.py [path of the .env file]

The API keys come from .env. The database password, the API token and the login's cookie secret
are made here the first time and then kept, because the database is created with its password.
It prints names, never values."""

import json
import secrets
import subprocess
import sys
from pathlib import Path

API_KEYS = ("DEEPSEEK_API_KEY", "OPENAI_API_KEY")
MADE_HERE = ("POSTGRES_PASSWORD", "SIEVE_API_TOKEN", "LOGIN_COOKIE_SECRET")


def read_env(path: Path) -> dict[str, str]:
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        name, separator, value = line.strip().removeprefix("export ").partition("=")
        if separator and not name.startswith("#"):
            values[name.strip()] = value.strip().strip("'\"")
    return values


def aws(*args: str, stdin: str = "") -> str:
    done = subprocess.run(["aws", *args], input=stdin, stdout=subprocess.PIPE, text=True)
    if done.returncode != 0:
        sys.exit(done.returncode)
    return done.stdout


def put(name: str, value: str) -> None:
    # The value goes through standard input, because other programs can list the command line.
    parameter = ("--name", f"/sieve/{name}", "--type", "SecureString", "--overwrite")
    aws("ssm", "put-parameter", *parameter, "--value", "file:///dev/stdin", stdin=value)
    print(f"saved /sieve/{name}")


def main() -> None:
    env = read_env(Path(sys.argv[1] if len(sys.argv) > 1 else ".env"))
    missing = [name for name in API_KEYS if not env.get(name)]
    if missing:
        sys.exit(f"not in the .env file: {', '.join(missing)}")
    by_path = ("ssm", "get-parameters-by-path", "--path", "/sieve", "--output", "json")
    listed = aws(*by_path, "--query", "Parameters[].Name")
    saved = {name.removeprefix("/sieve/") for name in json.loads(listed)}
    for name in API_KEYS:
        put(name, env[name])
    for name in MADE_HERE:
        if name in saved:
            print(f"kept  /sieve/{name}")
        else:
            put(name, secrets.token_hex(16))


if __name__ == "__main__":
    main()
