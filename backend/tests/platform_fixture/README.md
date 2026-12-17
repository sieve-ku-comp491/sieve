# Platform fixtures

Saved answers of the HackerOne Hacker API, so that no test calls HackerOne (requirement S3, docs/platform.md).

`hackerone/structured_scopes_page_1.json` and `hackerone/structured_scopes_page_2.json` are the two pages of `GET /v1/hackers/programs/example-org/structured_scopes?page[size]=100` for a made-up program, `example-org`. They follow the fields of HackerOne's API reference (https://api.hackerone.com/hacker-resources/), checked on 13 Dec 2026: each item has an `id`, `type` `structured-scope` and `attributes` with `asset_type`, `asset_identifier`, `eligible_for_bounty`, `eligible_for_submission`, `instruction`, `max_severity` and the CIA requirements, and `links.next` leads to the next page. We have no program whose real answers we may publish, so the assets are invented: four in scope, among them a wildcard for the owner's other repositories and a web application, and four out of scope.
