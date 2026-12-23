"""Any tool's SARIF output as findings, with the shared mapping only. Every uploaded plug-in uses
it, so an upload brings no code into the API or the worker (docs/interfaces.md, "Adding and
removing a plug-in")."""

from app.adapters.base import BaseSarifAdapter


class SharedSarifAdapter(BaseSarifAdapter):
    """Masks nothing: only the Gitleaks adapter knows that a flagged line holds a secret."""

    tool = "sarif"
