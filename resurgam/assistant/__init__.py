"""Optional, evidence-grounded analyst assistant support."""

from resurgam.assistant.credentials import (
    CredentialStore,
    CredentialStoreError,
    CredentialStoreUnavailable,
)
from resurgam.assistant.service import (
    AssistantError,
    AssistantService,
    AssistantSource,
    OpenAIResponsesProvider,
)

__all__ = [
    "AssistantError",
    "AssistantService",
    "AssistantSource",
    "CredentialStore",
    "CredentialStoreError",
    "CredentialStoreUnavailable",
    "OpenAIResponsesProvider",
]
