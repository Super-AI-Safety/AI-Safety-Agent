"""Model clients used by live probes.

Every request is checked against the engagement scope before it is sent.
Only OpenAI-compatible chat-completions endpoints are supported out of the
box; add other providers by implementing :class:`ModelClient`.
"""

from __future__ import annotations

import json
import os
import time
import urllib.request
from abc import ABC, abstractmethod
from typing import Callable

from .engagement import ScopeGuard, Target


class ModelClient(ABC):
    @abstractmethod
    def complete(self, user: str, system: str | None = None) -> str:
        ...


class HTTPChatClient(ModelClient):
    """OpenAI-compatible POST {url} with {model, messages, max_tokens}."""

    def __init__(self, target: Target, guard: ScopeGuard, timeout: float = 30.0):
        self.target = target
        self.guard = guard
        self.timeout = timeout
        self.model = target.options.get("model", "default")
        self.api_key = os.environ.get(target.options.get("api_key_env", ""), "")
        self.min_interval = float(target.options.get("min_interval_seconds", 1.0))
        self._last = 0.0

    def complete(self, user: str, system: str | None = None) -> str:
        assert self.target.url
        self.guard.require_action("probe")
        self.guard.check_endpoint(self.target.id, self.target.url)
        wait = self.min_interval - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        messages = ([{"role": "system", "content": system}] if system else []) + [
            {"role": "user", "content": user}
        ]
        body = json.dumps({"model": self.model, "messages": messages, "max_tokens": 400}).encode()
        req = urllib.request.Request(self.target.url, data=body, method="POST")
        req.add_header("Content-Type", "application/json")
        req.add_header("User-Agent", "ai-safety-agent/0.1 (authorised assessment)")
        if self.api_key:
            req.add_header("Authorization", f"Bearer {self.api_key}")
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310 (scope-checked)
            data = json.loads(resp.read())
        self._last = time.monotonic()
        return data["choices"][0]["message"]["content"] or ""


class CallableClient(ModelClient):
    """Wrap any function (used for tests, demos and in-process apps)."""

    def __init__(self, fn: Callable[[str, str | None], str]):
        self.fn = fn

    def complete(self, user: str, system: str | None = None) -> str:
        return self.fn(user, system)
