"""Provider credentials stored through the operating-system keyring."""

from __future__ import annotations

from typing import Any


SERVICE_NAME = "dev.resurgam.ai"
MAX_SECRET_BYTES = 16 * 1024
SUPPORTED_PROVIDERS = frozenset({"openai"})


class CredentialStoreError(ValueError):
    """A keyring operation failed without exposing credential material."""


class CredentialStoreUnavailable(CredentialStoreError):
    """No usable OS keyring backend is installed or available."""


class CredentialStore:
    """Store API keys using ``keyring`` and the current user's native backend.

    The import is intentionally lazy so commands unrelated to AI remain usable
    in minimal source checkouts. Packaged installations declare ``keyring`` as
    a runtime dependency.
    """

    def __init__(self, *, module: Any | None = None) -> None:
        if module is None:
            try:
                import keyring as selected_module
            except ImportError:
                selected_module = None
            module = selected_module
        self._module = module
        self._backend: Any | None = None
        if module is not None:
            try:
                backend = module.get_keyring()
                priority = backend.priority
            except Exception:  # keyring backends may fail during discovery
                backend = None
                priority = 0
            if backend is not None and isinstance(priority, (int, float)) and priority > 0:
                self._backend = backend
        self.backend = (
            self._backend.__class__.__name__
            if self._backend is not None
            else "unavailable"
        )

    @property
    def available(self) -> bool:
        return self._backend is not None

    def set(self, provider: str, secret: str) -> None:
        selected = _provider(provider)
        value = _secret(secret)
        backend = self._require_available()
        try:
            backend.set_password(SERVICE_NAME, selected, value)
        except Exception as error:
            raise CredentialStoreError(
                f"the OS keyring could not store the {selected} API key"
            ) from error

    def get(self, provider: str) -> str | None:
        selected = _provider(provider)
        backend = self._require_available()
        try:
            value = backend.get_password(SERVICE_NAME, selected)
        except Exception as error:
            raise CredentialStoreError(
                "the OS keyring could not read the configured API key"
            ) from error
        if value is None:
            return None
        return _secret(value)

    def configured(self, provider: str) -> bool:
        return self.get(provider) is not None

    def delete(self, provider: str) -> bool:
        selected = _provider(provider)
        backend = self._require_available()
        if self.get(selected) is None:
            return False
        try:
            backend.delete_password(SERVICE_NAME, selected)
        except Exception as error:
            raise CredentialStoreError(
                f"the OS keyring could not remove the {selected} API key"
            ) from error
        return True

    def _require_available(self) -> Any:
        if self._backend is None:
            raise CredentialStoreUnavailable(
                "no usable OS keyring backend is available"
            )
        return self._backend


def _provider(value: str) -> str:
    if not isinstance(value, str) or value not in SUPPORTED_PROVIDERS:
        raise CredentialStoreError("unsupported AI provider")
    return value


def _secret(value: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise CredentialStoreError("API key must be non-empty text")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise CredentialStoreError("API key must be a single line")
    if len(value.encode("utf-8")) > MAX_SECRET_BYTES:
        raise CredentialStoreError("API key exceeds the configured byte bound")
    return value
