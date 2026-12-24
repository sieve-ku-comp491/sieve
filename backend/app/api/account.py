"""The account endpoints: who is signed in, and the API keys they connected (docs/llm-provider.md,
Keys of an account). A key goes in and never comes out: Sieve shows only its last characters."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException

from app.api.deps import Settings, get_account, get_settings
from app.api.models import AccountOut, ApiKeyIn, ProviderName
from app.api.security import json_from_the_ui
from app.llm.keys import EVALUATED, MODELS, KeyStore, NoWorkerKey, models_for
from app.store.accounts import Account

router = APIRouter(prefix="/account", tags=["account"])

LABELS = {
    "deepseek": "DeepSeek",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "qwen": "Alibaba Qwen",
    "glm": "Z.ai GLM",
    "bedrock": "Amazon Bedrock",
}
CHANGE_RESPONSES = {
    403: {"description": "the request comes from a web page other than the review web app"},
    409: {"description": "this Sieve has no accounts, so its API keys are in .env"},
    415: {"description": "the body is not application/json"},
    422: {"description": "not a provider in GET /account, or not an API key"},
}

Caller = Annotated[Account, Depends(get_account)]
Scoped = Annotated[Settings, Depends(get_settings)]


def get_keys(settings: Scoped) -> KeyStore:
    if not settings.accounts:
        raise HTTPException(409, "this Sieve has no accounts, its API keys are in .env")
    return KeyStore(settings.database_url)


Keys = Annotated[KeyStore, Depends(get_keys)]


@router.get("", response_model=AccountOut)
def read_account(account: Caller, settings: Scoped):
    """Who the request comes from, which providers' API keys they connected, and the models that
    triage their scans."""
    saved = {}
    if settings.accounts:
        saved = {key.provider: key for key in KeyStore(settings.database_url).saved()}
    return {
        "email": account.email,
        "accounts": settings.accounts,
        "sign_out_url": settings.sign_out_url,
        "providers": [
            {
                "name": name,
                "label": LABELS[name],
                "model": model,
                "evaluated": name in EVALUATED,
                "key": saved.get(name),
            }
            for name, model in (MODELS.items() if settings.accounts else ())
        ],
        "triage_models": models_for(saved) if settings.accounts else settings.models,
    }


@router.post(
    "/keys",
    response_model=AccountOut,
    dependencies=[Depends(json_from_the_ui)],
    responses=CHANGE_RESPONSES | {503: {"description": "the worker hasn't started yet"}},
)
def save_key(body: ApiKeyIn, keys: Keys, account: Caller, settings: Scoped):
    """Saves an API key, in place of an earlier one of the same provider. From then on, the
    account's scans are triaged with it."""
    _known(body.provider)
    try:
        keys.save(body.provider, body.key)
    except NoWorkerKey as error:
        raise HTTPException(503, str(error)) from None
    return read_account(account, settings)


@router.post(
    "/keys/remove",
    response_model=AccountOut,
    dependencies=[Depends(json_from_the_ui)],
    responses=CHANGE_RESPONSES,
)
def remove_key(body: ProviderName, keys: Keys, account: Caller, settings: Scoped):
    """Deletes the account's API key of this provider."""
    _known(body.provider)
    keys.remove(body.provider)
    return read_account(account, settings)


def _known(provider: str) -> None:
    if provider not in MODELS:
        raise HTTPException(422, f"no provider {provider[:50]!r}, choose from {', '.join(MODELS)}")
