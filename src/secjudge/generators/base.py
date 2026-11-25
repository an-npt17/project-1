"""Provider-agnostic LLM client interface (Gemini now, others later)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass


@dataclass(frozen=True)
class Completion:
    """One model response with the metadata we log on every call."""

    text: str
    model_id: str  # pinned model ID actually served
    input_tokens: int = 0
    output_tokens: int = 0


class LLMClient(ABC):
    """Send a prompt to a model and return its completion."""

    @abstractmethod
    def complete(self, prompt: str, *, system: str = "", temperature: float = 0.0) -> Completion:
        """Return the model's completion for ``prompt``."""
