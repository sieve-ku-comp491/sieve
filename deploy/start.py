"""Starts Sieve on its AWS instance (docs/deployment.md). systemd runs it on every boot, and again
every 30 seconds until it works, because the stack and deploy/keys.py write the settings after the
instance has started. With arguments, it runs that Docker Compose command with the same settings.

The settings go from Parameter Store to Docker Compose through this process's environment, so no
file in the checkout holds a secret. It needs Ubuntu's python3-boto3."""

import os
import sys
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent.parent
FROM_THE_STACK = (
    "SIEVE_URL",
    "SIEVE_SIGN_OUT_URL",
    "LOGIN_POOL_ID",
    "LOGIN_ISSUER",
    "LOGIN_HOST",
    "LOGIN_CLIENT_ID",
)
FROM_KEYS_PY = (
    "POSTGRES_PASSWORD",
    "SIEVE_APP_PASSWORD",
    "SIEVE_API_TOKEN",
    "SIEVE_KEYS_SECRET",
    "LOGIN_COOKIE_SECRET",
)
COMPOSE = ("docker", "compose", "-f", "docker-compose.yml", "-f", "deploy/docker-compose.aws.yml")
UP = ("up", "--detach", "--build", "--remove-orphans")


def read_settings() -> dict[str, str]:
    pages = boto3.client("ssm").get_paginator("get_parameters_by_path")
    settings = {
        parameter["Name"].removeprefix("/sieve/"): parameter["Value"]
        for page in pages.paginate(Path="/sieve", WithDecryption=True)
        for parameter in page["Parameters"]
    }
    missing = [name for name in FROM_THE_STACK + FROM_KEYS_PY if name not in settings]
    if missing:
        sys.exit(f"not in Parameter Store yet: {', '.join(missing)}")
    client = boto3.client("cognito-idp").describe_user_pool_client(
        UserPoolId=settings["LOGIN_POOL_ID"], ClientId=settings["LOGIN_CLIENT_ID"]
    )
    return settings | {
        "LOGIN_CLIENT_SECRET": client["UserPoolClient"]["ClientSecret"],
        "POSTGRES_USER": "sieve",
        "POSTGRES_DB": "sieve",
        # The owner of the tables, for the migrations, and what everything else logs in as.
        "OWNER_DATABASE_URL": f"postgresql://sieve:{settings['POSTGRES_PASSWORD']}@db:5432/sieve",
        "DATABASE_URL": f"postgresql://sieve_app:{settings['SIEVE_APP_PASSWORD']}@db:5432/sieve",
    }


def main() -> None:
    environment = os.environ | read_settings()
    os.chdir(ROOT)
    command = [*COMPOSE, *(sys.argv[1:] or UP)]
    os.execvpe(command[0], command, environment)


if __name__ == "__main__":
    main()
