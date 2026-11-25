"""LLM clients behind a provider registry."""

from secjudge.generators.base import Completion, LLMClient
from secjudge.registry import Registry

PROVIDERS: Registry[LLMClient] = Registry("provider")
register_provider = PROVIDERS.register

__all__ = ["PROVIDERS", "Completion", "LLMClient", "register_provider"]
