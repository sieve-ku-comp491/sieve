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

Sieve reports on source code, so a report's asset is the repository of the scan its findings come from. The two sides of the check are matched differently, so that a doubt always ends in a refusal.

The program allows a report on the repository only when its imported scope has a `SOURCE_CODE` asset that is eligible for submission and names that repository strictly:

- by its URL, compared as the scope file compares URLs (F2), with the owner and the name in lowercase as GitHub compares them: `https://github.com/example-org/shop`, `github.com/Example-Org/Shop` and `https://GitHub.com/example-org/shop.git` are the same repository, or
- by a wildcard for its owner, `https://github.com/example-org/*`, which covers each repository directly under `example-org`.

Assets of other types, such as `URL` or `WILDCARD` for a running web application, never allow a repository.

An asset the program lists as out of scope excludes the repository loosely, and wins over an in-scope wildcard. Any asset type counts, the owner and the name are compared in lowercase, and the listing excludes the repository when it names its host, with or without `www.`, and its path segments match the repository's as far as both go, with `*` read as a pattern. So with `https://github.com/acme/*` in scope, a report on `https://github.com/acme/legacy-app` is refused when the program lists as out of scope `https://github.com/acme/Legacy-App`, `github.com/acme/legacy-app` as a `URL` or `OTHER` asset, `https://github.com/acme/legacy-app/tree/main`, `https://github.com/acme/legacy-*` or the owner `https://github.com/acme`.

A refusal names the repository and the program, and the out-of-scope asset when there is one:

    $ docker compose run --rm worker python -m app.platform check-report <report ID> --program example-org
    https://github.com/example-org/legacy-admin is listed as out of scope (asset 1005) in the scope of hackerone program example-org

A report on a program whose scope hasn't been imported is refused too, with the command that imports it.

The scope file (F2) still decides which repositories Sieve scans at all. The program's scope is checked on top of it, for reports addressed to that program. Exporting a report doesn't check a program's scope, because an exported file is addressed to no program: `check-report` checks one by hand, and submission to the mock platform server (S4, #133) runs the same check before it sends anything.

## Tests

`tests/test_platform_hackerone.py` and `tests/test_platform_scope.py` use saved Hacker API answers in `tests/platform_fixture/hackerone/`, so CI never calls HackerOne. The answers are two pages of a made-up program, `example-org`, in the fields of HackerOne's API reference, with eight assets: four in scope, among them a wildcard and a web application, and four out of scope. The scope check rejects every out-of-scope asset of the saved scope and every repository it doesn't list (S3), both on its own and for a report in the findings store, and an out-of-scope listing in each of the forms above wins over an in-scope wildcard. An identifier, type or ID with a control character is refused at import, since the listing prints them.
