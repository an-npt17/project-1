"""Generic name -> class registry used by every pluggable component."""

from __future__ import annotations

from collections.abc import Callable


class Registry[T]:
    """Map string names to component classes.

    Args:
        kind: Human-readable component kind, used in error messages.
    """

    def __init__(self, kind: str) -> None:
        self.kind = kind
        self._items: dict[str, type[T]] = {}

    def register(self, name: str) -> Callable[[type[T]], type[T]]:
        """Return a class decorator that registers the class under ``name``."""

        def decorator(cls: type[T]) -> type[T]:
            if name in self._items:
                raise ValueError(f"{self.kind} '{name}' is already registered")
            self._items[name] = cls
            return cls

        return decorator

    def get(self, name: str) -> type[T]:
        """Look up a registered class.

        Raises:
            KeyError: When ``name`` is not registered.
        """
        try:
            return self._items[name]
        except KeyError:
            known = ", ".join(sorted(self._items)) or "<none>"
            raise KeyError(f"unknown {self.kind} '{name}' (known: {known})") from None

    def names(self) -> list[str]:
        """Return registered names in sorted order."""
        return sorted(self._items)

    def __contains__(self, name: object) -> bool:
        return name in self._items
