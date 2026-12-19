"""URL routing for ``pretix-paymos`` event-scoped webhook endpoints.

Matches official pretix payment plugin convention (``event_patterns`` only;
``urlpatterns`` remains empty so event URLs are never duplicated at root).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from .views import PaymosWebhookView

try:  # pragma: no cover - active inside real Django / pretix deployments
    from django.urls import include, re_path
    from pretix.multidomain import event_url

    event_patterns: list[Any] = [
        re_path(
            r"^paymos/",
            include(
                [
                    event_url(
                        r"^webhook/$",
                        PaymosWebhookView.as_view(),
                        name="webhook",
                        require_live=False,
                    ),
                ]
            ),
        ),
    ]
except ImportError:

    @dataclass(frozen=True)
    class _FallbackRoute:
        pattern: str
        view: Any
        name: str
        require_live: bool = False

    event_patterns = [
        _FallbackRoute(
            pattern=r"^paymos/webhook/$",
            view=PaymosWebhookView.as_view(),
            name="webhook",
            require_live=False,
        )
    ]

urlpatterns: list[Any] = []

__all__ = (
    "event_patterns",
    "urlpatterns",
)
