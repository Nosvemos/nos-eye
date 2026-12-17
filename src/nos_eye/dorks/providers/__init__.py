"""Search API providers for the `api` dork mode."""

from __future__ import annotations

from nos_eye.dorks.providers.base import SearchHit, SearchProvider
from nos_eye.dorks.providers.brave import BraveProvider
from nos_eye.dorks.providers.mojeek import MojeekProvider


def builtin_providers() -> dict[str, SearchProvider]:
    providers: list[SearchProvider] = [BraveProvider(), MojeekProvider()]
    return {provider.meta.name: provider for provider in providers}


__all__ = ["BraveProvider", "MojeekProvider", "SearchHit", "SearchProvider", "builtin_providers"]
