"""API keys that people connect themselves (docs/llm-provider.md, Keys of an account).

The API seals a key for the worker as soon as it gets it. It can't open it again, and neither can
someone with a copy of the database. The worker opens the keys of the account whose job it does,
with SIEVE_KEYS_SECRET, which no other service gets."""

import logging
import re
from collections.abc import Collection, Mapping
from dataclasses import dataclass
from datetime import datetime

import psycopg
from nacl.exceptions import CryptoError
from nacl.public import PrivateKey, PublicKey, SealedBox
from psycopg.rows import class_row

from app.llm.catalog import Catalog
from app.llm.client import load_provider_class
from app.llm.provider import LLMProvider

log = logging.getLogger(__name__)

# The providers a person can connect, and the model that triages with each one's key. The first
# two are the models of our evaluation, in its order (docs/evaluation.md, The two models), and the
# others their provider's cheapest one in models.json, which we haven't evaluated. Bedrock
# comes last because its model costs the most.
MODELS = {
    "deepseek": "deepseek-flash",
    "openai": "gpt-6-luna",
    "anthropic": "claude-haiku-5-5",
    "qwen": "qwen3.8-flash",
    "glm": "glm-5.3-flash",
    "bedrock": "global.amazon.ergo-1.0",
}
EVALUATED = ("deepseek", "openai")

SAVED = "SELECT provider, ending, saved_at FROM api_keys ORDER BY provider"
SAVE = """
INSERT INTO api_keys (provider, sealed, ending) VALUES (%s, %s, %s)
ON CONFLICT (account_id, provider)
DO UPDATE SET sealed = EXCLUDED.sealed, ending = EXCLUDED.ending, saved_at = now()
"""
PUBLISH = """
INSERT INTO worker_key (public_key) VALUES (%s)
ON CONFLICT ((true)) DO UPDATE SET public_key = EXCLUDED.public_key
"""


class NoWorkerKey(RuntimeError):
    """The worker hasn't started yet, so there is nothing to seal a key with."""


@dataclass(frozen=True)
class SavedKey:
    provider: str
    ending: str
    saved_at: datetime


def models_for(providers: Collection[str]) -> tuple[str, ...]:
    """The models that triage for someone with keys for these providers: the one or two of our
    evaluation, or else one of another provider. Without a key there are none."""
    evaluated = tuple(MODELS[name] for name in EVALUATED if name in providers)
    return evaluated or tuple(model for name, model in MODELS.items() if name in providers)[:1]


def providers_with(keys: Mapping[str, str], catalog: Catalog) -> dict[str, LLMProvider]:
    return {
        name: load_provider_class(catalog.providers[name])(api_key=key)
        for name, key in keys.items()
    }


def keys_secret(value: str | None) -> PrivateKey:
    """The worker's key from SIEVE_KEYS_SECRET: 32 bytes as 64 hexadecimal characters."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", (value or "").strip()):
        raise ValueError(
            "SIEVE_KEYS_SECRET must be 64 hexadecimal characters, such as from "
            "python3 -c 'import secrets; print(secrets.token_hex(32))'"
        )
    return PrivateKey(bytes.fromhex(value.strip()))


def publish(conninfo: str, secret: PrivateKey) -> None:
    """Gives the API what it seals keys with."""
    with psycopg.connect(conninfo) as conn:
        conn.execute(PUBLISH, (bytes(secret.public_key),))


class KeyStore:
    """The API keys of the account that conninfo works for (app.store.accounts)."""

    def __init__(self, conninfo: str):
        self.conninfo = conninfo

    def saved(self) -> list[SavedKey]:
        with psycopg.connect(self.conninfo, row_factory=class_row(SavedKey)) as conn:
            return conn.execute(SAVED).fetchall()

    def save(self, provider: str, key: str) -> None:
        """Saves the key, in place of an earlier one for this provider."""
        with psycopg.connect(self.conninfo) as conn:
            row = conn.execute("SELECT public_key FROM worker_key").fetchone()
            if row is None:
                raise NoWorkerKey("the worker isn't ready to take API keys yet")
            sealed = SealedBox(PublicKey(row[0])).encrypt(key.encode("utf-8"))
            conn.execute(SAVE, (provider, sealed, key[-4:]))

    def remove(self, provider: str) -> None:
        with psycopg.connect(self.conninfo) as conn:
            conn.execute("DELETE FROM api_keys WHERE provider = %s", (provider,))

    def open(self, secret: PrivateKey) -> dict[str, str]:
        """The keys themselves, by provider, for the worker. One that was sealed for an earlier
        SIEVE_KEYS_SECRET is left out, as if it weren't there."""
        with psycopg.connect(self.conninfo) as conn:
            rows = conn.execute("SELECT provider, sealed FROM api_keys").fetchall()
        box, keys = SealedBox(secret), {}
        for provider, sealed in rows:
            try:
                keys[provider] = box.decrypt(sealed).decode("utf-8")
            except CryptoError:
                log.warning("the saved %s key can't be opened with SIEVE_KEYS_SECRET", provider)
        return keys
