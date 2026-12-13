# Platform module (stretch)

The platform module, `backend/app/platform/`, connects Sieve to bug bounty programs, as far as the stretch goals go: it imports a program's scope from HackerOne and checks that a report is on an asset in that scope (requirement S3, T5.3, #132). Sieve still submits nothing to a real program (docs/requirements.md, Out of scope).

## Importing a program's scope

The researcher's HackerOne API name and token go in `.env`:

    HACKERONE_API_USERNAME=<API identifier>
    HACKERONE_API_TOKEN=<API token>

HackerOne makes them under Settings, API Token, for a hacker account. Only the worker gets `.env` (docs/architecture.md), so the commands run in the worker container:

    docker compose run --rm worker python -m app.platform import-scope <handle>
    docker compose run --rm worker python -m app.platform scope <handle>

`import-scope` reads every page of `GET https://api.hackerone.com/v1/hackers/programs/<handle>/structured_scopes` with Basic authentication, saves the program's assets in `program_scopes` and `program_assets` (docs/database.md), in place of an earlier import, and lists each asset as in scope or out of scope, with its type, its identifier and its ID on HackerOne. `scope` lists the scope saved at the last import.

The token leaves the machine only as the authentication header of requests to `api.hackerone.com` (docs/data-flow.md). The client follows no redirect, and a `next` page link on another host stops the import before the token is sent there. The token isn't written to the database, the output or an error message: a refused token is reported by the names of the two variables.

A handle is a program's handle as HackerOne writes it in the program's URL, such as `example-org` in `https://hackerone.com/example-org`: lowercase letters, digits, `_` and `-`. Any other handle is refused before a request.

## The scope check

Sieve reports on source code, so a report's asset is the repository of the scan its findings come from. The check allows a report on a program only when the program's imported scope has a `SOURCE_CODE` asset that is eligible for submission and names that repository:

- by its URL, compared as the scope file compares URLs (F2): `https://github.com/example-org/shop`, `github.com/example-org/shop` and `https://GitHub.com/example-org/shop.git` are the same repository, or
- by a wildcard for its owner, `https://github.com/example-org/*`, which covers each repository directly under `example-org`.

An asset the program lists as out of scope wins over a wildcard. Assets of other types, such as `URL` or `WILDCARD` for a running web application, never allow a repository. A refusal names the repository and the program, and the out-of-scope asset when there is one:

    $ docker compose run --rm worker python -m app.platform check-report <report ID> --program example-org
    https://github.com/example-org/legacy-admin is listed as out of scope (asset 1005) in the scope of hackerone program example-org

A report on a program whose scope hasn't been imported is refused too, with the command that imports it.

The scope file (F2) still decides which repositories Sieve scans at all. The program's scope is checked on top of it, for reports addressed to that program.

## Tests

`tests/test_platform_hackerone.py` and `tests/test_platform_scope.py` use saved Hacker API answers in `tests/platform_fixture/hackerone/`, so CI never calls HackerOne. The answers are two pages of a made-up program, `example-org`, in the fields of HackerOne's API reference, with eight assets: four in scope, among them a wildcard and a web application, and four out of scope. The scope check rejects every out-of-scope asset of the saved scope and every repository it doesn't list (S3), both on its own and for a report in the findings store.
