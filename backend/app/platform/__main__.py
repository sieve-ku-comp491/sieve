"""python -m app.platform: a bug bounty program's scope (requirement S3) and submission to the
mock platform server (S4), as docs/platform.md describes.

  import-scope <handle>    imports the program's structured scope through the HackerOne Hacker
                           API, with HACKERONE_API_USERNAME and HACKERONE_API_TOKEN, saves it in
                           the findings store in place of an earlier import, and lists it
  scope <handle>           lists the scope saved at the last import
  check-report <report ID> --program <handle>
                           says which in-scope asset the report is on, or refuses it, naming
                           the repository, when the program's scope doesn't allow it
  submit <report ID> --program <handle> --by <name>
                           submits the exported report to the mock platform server at
                           SIEVE_PLATFORM_URL (http://mock-platform:8090/v1 by default), and
                           refuses any other address, a report that isn't exported, and one on
                           an asset outside the program's imported scope

It connects to DATABASE_URL. Against the Compose database it runs in the worker container, which
has .env: docker compose run --rm worker python -m app.platform import-scope <handle>.
"""

import argparse
import os
import sys
from collections.abc import Callable, Mapping

from app.platform.hackerone import (
    Credentials,
    HackerOneClient,
    HackerOneError,
    Transport,
    check_handle,
    urllib_transport,
)
from app.platform.scope import (
    NoProgramScope,
    OutsideProgramScope,
    ProgramScope,
    check_report,
    load_scope,
    save_scope,
)
from app.platform.submit import (
    MOCK_PLATFORM_URL,
    PLATFORM_URL_VARIABLE,
    SubmissionRefused,
    submit_report,
)

PLATFORM = "hackerone"

ClientFactory = Callable[[Mapping[str, str]], HackerOneClient]


def hackerone_client(env: Mapping[str, str]) -> HackerOneClient:
    return HackerOneClient(Credentials.from_env(env))


def main(
    argv: list[str] | None = None,
    env: Mapping[str, str] | None = None,
    client_factory: ClientFactory = hackerone_client,
    transport: Transport = urllib_transport,
) -> int:
    env = os.environ if env is None else env
    parser = argparse.ArgumentParser(prog="python -m app.platform")
    commands = parser.add_subparsers(dest="command", required=True)
    importing = commands.add_parser("import-scope", help="import a HackerOne program's scope")
    importing.add_argument("handle", type=_handle)
    listing = commands.add_parser("scope", help="list a program's imported scope")
    listing.add_argument("handle", type=_handle)
    checking = commands.add_parser("check-report", help="check a report against a scope")
    checking.add_argument("report_id")
    checking.add_argument("--program", type=_handle, required=True, help="the program's handle")
    submitting = commands.add_parser("submit", help="submit a report to the mock platform")
    submitting.add_argument("report_id")
    submitting.add_argument("--program", type=_handle, required=True, help="the program's handle")
    submitting.add_argument("--by", required=True, help="who submits it")
    args = parser.parse_args(argv)

    conninfo = env.get("DATABASE_URL")
    if not conninfo:
        print("DATABASE_URL is not set", file=sys.stderr)
        return 2
    try:
        if args.command == "import-scope":
            assets = client_factory(env).structured_scopes(args.handle)
            scope = save_scope(conninfo, PLATFORM, args.handle, assets)
            print(
                f"imported the scope of {PLATFORM} program {scope.handle}: "
                f"{len(scope.in_scope)} in scope, {len(scope.out_of_scope)} out of scope"
            )
            _list(scope)
        elif args.command == "scope":
            scope = load_scope(conninfo, PLATFORM, args.handle)
            if scope is None:
                raise NoProgramScope(PLATFORM, args.handle)
            print(
                f"{PLATFORM} program {scope.handle}, imported {scope.imported_at:%Y-%m-%d %H:%M %Z}"
            )
            _list(scope)
        elif args.command == "submit":
            submission = submit_report(
                conninfo,
                args.report_id,
                args.program,
                args.by,
                platform_url=env.get(PLATFORM_URL_VARIABLE) or MOCK_PLATFORM_URL,
                transport=transport,
            )
            print(
                f"report {submission.report_id} submitted to {PLATFORM} program "
                f"{submission.handle} on the mock platform server {submission.platform_url}, "
                f"as report {submission.remote_id}, on asset {submission.asset_remote_id}"
            )
        else:
            asset = check_report(conninfo, args.report_id, PLATFORM, args.program)
            print(
                f"report {args.report_id} is on {asset.identifier}, in the scope of {PLATFORM} "
                f"program {args.program} (asset {asset.remote_id})"
            )
    except (
        HackerOneError,
        NoProgramScope,
        OutsideProgramScope,
        SubmissionRefused,
        LookupError,
        ValueError,
    ) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


def _list(scope: ProgramScope) -> None:
    for asset in scope.assets:
        place = "in scope    " if asset.in_scope else "out of scope"
        print(f"  {place}  {asset.asset_type:<12} {asset.identifier}  (asset {asset.remote_id})")


def _handle(value: str) -> str:
    try:
        return check_handle(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


if __name__ == "__main__":
    sys.exit(main())
