"""The one way Sieve calls an LLM: template, cache, budget, provider, cost, call log."""

import importlib
import logging
import os
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal

from app.llm.budget import Budget
from app.llm.cache import ResponseCache, cache_key
from app.llm.call_log import CallLog, CallRecord
from app.llm.catalog import Catalog, ModelInfo
from app.llm.provider import LLMProvider, ProviderError, RequestBlocked
from app.llm.templates import PromptTemplate, is_data_block
from app.llm.types import (
    BLOCKED_PHRASE,
    CodeBlock,
    LLMRequest,
    LLMResponse,
    Message,
    StopReason,
)

DEFAULT_MAX_TOKENS = 16000
# How many seconds to wait before a request that the API blocked is sent again. One that is
# blocked every time counts as refused, so that a run goes on without that answer.
BLOCKED_WAITS = (5, 20)
# After this many of those in a row, with no answer in between, the API blocks everything, and a
# run should fail and say so instead of ending without answers.
MAX_BLOCKED = 10

log = logging.getLogger(__name__)


class LLMClient:
    """Sends prompts for one run, such as a triage run, within that run's budget.

    Every call, including a cache hit or a failed call, is written to the call log with its
    prompt, response, exact model version, tokens, cost and duration, and with job_id and
    triage_run_id, so a triage run's cost is the sum of its calls.
    """

    def __init__(
        self,
        providers: Mapping[str, LLMProvider],
        catalog: Catalog,
        budget: Budget,
        call_log: CallLog,
        cache: ResponseCache,
        job_id: str | None = None,
        triage_run_id: str | None = None,
    ):
        self.providers = providers
        self.catalog = catalog
        self.budget = budget
        self.call_log = call_log
        self.cache = cache
        self.job_id = job_id
        self.triage_run_id = triage_run_id
        # How many requests in a row stayed blocked. Several threads can ask at once.
        self._blocked = 0
        self._counting = threading.Lock()

    def build_request(
        self,
        template: PromptTemplate,
        values: Mapping[str, object],
        code: Sequence[CodeBlock] = (),
        *,
        model: str | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        effort: str | None = None,
        history: Sequence[Message] = (),
    ) -> LLMRequest:
        """The request ask() would send, for example to check its worst-case cost first.

        Without a model, the request goes to default_model from models.json. `history` holds
        earlier turns of the same conversation. They go between the system message and the new
        data block. Each one is an answer from the model or a user message made by data_block,
        such as a tool result, so text from the scanned repository can't reach the model outside
        a data block.
        """
        for message in history:
            if message.role != "assistant" and not (
                message.role == "user" and is_data_block(message.content)
            ):
                raise ValueError(
                    "history can hold only assistant messages and user messages made by "
                    f"data_block, and it has a {message.role} message that is neither"
                )
        model = self._model_or_default(model)
        info = self.catalog.get(model)
        system, data = template.render(values, code)
        return LLMRequest(
            model=model,
            messages=(system, *history, data),
            max_tokens=max_tokens,
            effort=effort,
            temperature=0.0 if info.temperature else None,
            server_fallbacks=info.server_fallbacks,
        )

    def ask(
        self,
        template: PromptTemplate,
        values: Mapping[str, object],
        code: Sequence[CodeBlock] = (),
        *,
        model: str | None = None,
        max_tokens: int = DEFAULT_MAX_TOKENS,
        effort: str | None = None,
        history: Sequence[Message] = (),
        sample: int = 0,
    ) -> LLMResponse:
        """Renders the template and sends it to the model, or answers from the cache.

        Without a model, the call goes to default_model from models.json. sample numbers the
        asks of a request that is asked more than once, so that each gets an answer of its own
        and not the cached answer of another, and sample 0 is the request asked once. Raises
        BudgetExceeded, before anything is sent, when the worst-case cost doesn't fit in the
        budget, and ProviderError when the call fails. A request that the API blocks is sent
        again after BLOCKED_WAITS, and one that stays blocked gets an answer without text that
        ended in REFUSAL.
        """
        model = self._model_or_default(model)
        request = self.build_request(
            template,
            values,
            code,
            model=model,
            max_tokens=max_tokens,
            effort=effort,
            history=history,
        )
        info = self.catalog.get(model)
        provider = self._provider(info.provider)
        key = cache_key(request, sample)

        cached = self.cache.get(key)
        if cached is not None:
            hit = replace(cached, cost_usd=Decimal(0), duration_ms=0, cached=True, call_id=None)
            return self._log(provider, request, key, template, hit)

        for wait in BLOCKED_WAITS:
            try:
                return self._send(provider, info, request, key, template)
            except RequestBlocked:
                time.sleep(wait)
        try:
            return self._send(provider, info, request, key, template)
        except RequestBlocked:
            with self._counting:
                self._blocked += 1
                if self._blocked >= MAX_BLOCKED:
                    raise
        log.warning(
            "%s blocked a %s request %d times, so it counts as refused",
            request.model,
            template.name,
            len(BLOCKED_WAITS) + 1,
        )
        return LLMResponse(
            text="",
            model_version=request.model,
            stop_reason=StopReason.REFUSAL,
            raw_stop_reason=BLOCKED_PHRASE,
            attempts=(),
        )

    def _send(
        self,
        provider: LLMProvider,
        info: ModelInfo,
        request: LLMRequest,
        key: str,
        template: PromptTemplate,
    ) -> LLMResponse:
        """Sends the request once, within the budget, and logs and caches what came back."""
        reservation = self.budget.reserve(self.catalog.worst_case_cost(info, request))
        started_at = _utc_now()
        started = time.monotonic()
        try:
            response = provider.complete(request)
        except Exception as error:
            reservation.release()
            self._log_failure(provider, request, key, template, error, _elapsed_ms(started))
            raise
        with self._counting:
            self._blocked = 0
        cost = self.catalog.cost(provider.name, response.attempts, (started_at, _utc_now()))
        reservation.charge(cost)

        response = replace(response, cost_usd=cost, duration_ms=_elapsed_ms(started), cached=False)
        response = self._log(provider, request, key, template, response)
        if response.stop_reason is StopReason.COMPLETE and response.text.strip():
            self.cache.put(key, response)
        return response

    def _model_or_default(self, model: str | None) -> str:
        if model:
            return model
        if self.catalog.default_model is None:
            raise ValueError("the call names no model and models.json has no default_model")
        return self.catalog.default_model

    def _provider(self, name: str) -> LLMProvider:
        try:
            return self.providers[name]
        except KeyError:
            raise ProviderError(
                f"no {name} provider is set up, check its API key in .env", retryable=False
            ) from None

    def _log(
        self,
        provider: LLMProvider,
        request: LLMRequest,
        key: str,
        template: PromptTemplate,
        response: LLMResponse,
    ) -> LLMResponse:
        record = CallRecord(
            provider=provider.name,
            model=request.model,
            messages=request.messages,
            max_tokens=request.max_tokens,
            cache_key=key,
            cached=response.cached,
            cost_usd=response.cost_usd,
            duration_ms=response.duration_ms,
            model_version=response.model_version,
            response_text=response.text,
            stop_reason=response.stop_reason.value,
            raw_stop_reason=response.raw_stop_reason,
            # A cache hit used no tokens. The response keeps the usage of the original call.
            attempts=() if response.cached else response.attempts,
            effort=request.effort,
            temperature=request.temperature,
            template_name=template.name,
            template_version=template.version,
            job_id=self.job_id,
            triage_run_id=self.triage_run_id,
            request_id=response.request_id,
        )
        self._record(record)
        return replace(response, call_id=record.id)

    def _log_failure(
        self,
        provider: LLMProvider,
        request: LLMRequest,
        key: str,
        template: PromptTemplate,
        error: Exception,
        duration_ms: int,
    ) -> None:
        self._record(
            CallRecord(
                provider=provider.name,
                model=request.model,
                messages=request.messages,
                max_tokens=request.max_tokens,
                cache_key=key,
                cached=False,
                cost_usd=Decimal(0),
                duration_ms=duration_ms,
                effort=request.effort,
                temperature=request.temperature,
                template_name=template.name,
                template_version=template.version,
                job_id=self.job_id,
                triage_run_id=self.triage_run_id,
                error=f"{type(error).__name__}: {error}",
            )
        )

    def _record(self, record: CallRecord) -> None:
        """Writes the record to the call log, or to the error log if that write fails.

        A failed write doesn't raise, so a paid answer still reaches the caller and a failed
        call still raises its own ProviderError. The error log keeps the whole record.
        """
        try:
            self.call_log.record(record)
        except Exception:
            log.exception("could not write call %s to the call log: %r", record.id, record)


def providers_from_env(catalog: Catalog) -> dict[str, LLMProvider]:
    """The providers listed in models.json whose API key is set in the environment."""
    providers: dict[str, LLMProvider] = {}
    for name, target in catalog.providers.items():
        provider_class = load_provider_class(target)
        if provider_class.name != name:
            raise ValueError(
                f"models.json lists {target} as {name}, but its name is {provider_class.name}"
            )
        if os.environ.get(provider_class.api_key_variable, "").strip():
            providers[name] = provider_class()
    return providers


def load_provider_class(target: str) -> type[LLMProvider]:
    """Imports a provider class from its "module:Class" entry in models.json."""
    module_name, _, class_name = target.partition(":")
    return getattr(importlib.import_module(module_name), class_name)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _elapsed_ms(started: float) -> int:
    return int((time.monotonic() - started) * 1000)
