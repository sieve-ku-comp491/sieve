"""Makes Sieve's secrets and saves them in AWS Parameter Store, encrypted, where its instance reads
them (docs/deployment.md). Run it with the AWS profile and region of the stack:

    AWS_PROFILE=<profile> AWS_REGION=eu-central-1 python3 deploy/keys.py

These are the passwords of the database's owner and of the role that Sieve logs in with, the API
token, the secret that opens the API keys people connect and the key of the login's cookie. One that
is there already is kept, because the database was created with its password and the API keys were
sealed for their secret. It prints names, never values."""

import json
import os
import secrets
import subprocess
import sys

# How many random bytes each one has. Two hexadecimal characters stand for a byte.
MADE_HERE = {
    "POSTGRES_PASSWORD": 16,
    "SIEVE_APP_PASSWORD": 16,
    "SIEVE_API_TOKEN": 16,
    "SIEVE_KEYS_SECRET": 32,
    "LOGIN_COOKIE_SECRET": 16,
}


def aws(*args: str, stdin: str = "") -> str:
    done = subprocess.run(["aws", *args], input=stdin, stdout=subprocess.PIPE, text=True)
    if done.returncode != 0:
        sys.exit(done.returncode)
    return done.stdout


def main() -> None:
    if os.name == "nt":
        sys.exit("Windows has no /dev/stdin: run this in WSL or AWS CloudShell (docs/deployment.md)")
    by_path = ("ssm", "get-parameters-by-path", "--path", "/sieve", "--output", "json")
    saved = json.loads(aws(*by_path, "--query", "Parameters[].Name"))
    for name, size in MADE_HERE.items():
        if f"/sieve/{name}" in saved:
            print(f"kept  /sieve/{name}")
            continue
        # The value goes through standard input, because other programs can list command lines.
        parameter = ("--name", f"/sieve/{name}", "--type", "SecureString")
        value = secrets.token_hex(size)
        aws("ssm", "put-parameter", *parameter, "--value", "file:///dev/stdin", stdin=value)
        print(f"saved /sieve/{name}")


if __name__ == "__main__":
    main()
