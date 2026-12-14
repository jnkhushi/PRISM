"""May this repository's code be sent to a model provider? (NFR-SEC-7, NFR-SEC-8, decision O3)

Four separate people or moments have to say yes, and any missing yes means no.
"""

from prism.core.config import Settings
from prism.db.models import Repository


def refusal(settings: Settings, repository: Repository, provider: str) -> str | None:
    """Why code must not be sent, or None when every condition holds."""
    if not settings.llm_enabled:
        return "model calls are switched off on this server"
    if not settings.llm_data_terms_approved:
        return "the provider's data terms are not approved (decision O3)"
    if repository.llm_opt_in_at is None:
        return "this repository has not opted in"
    if repository.llm_provider_acknowledged != provider:
        # Consent names a provider. Changing provider means asking again.
        return "this repository opted in to a different provider"
    return None
