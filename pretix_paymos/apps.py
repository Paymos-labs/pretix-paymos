"""Django/pretix ``PluginConfig`` and ``PretixPluginMeta`` definition for ``pretix-paymos``."""

from __future__ import annotations

from ._version import __version__

try:  # pragma: no cover - active inside real Django / pretix deployments
    from django.utils.translation import gettext_lazy as _
    from pretix.base.plugins import PluginConfig as _BasePluginConfig
except ImportError:

    def _(text: str) -> str:
        return text

    class _BasePluginConfig:  # type: ignore[no-redef]
        """Minimal PluginConfig fallback when imported outside pretix."""

        default = True
        name = ""
        verbose_name = ""

        def ready(self) -> None:
            pass


class PluginApp(_BasePluginConfig):
    """pretix application configuration for Paymos Crypto Payments."""

    default = True
    name = "pretix_paymos"
    verbose_name = "Paymos Crypto Payments"

    class PretixPluginMeta:
        name = _("Paymos Crypto Payments")
        author = "Paymos Labs"
        description = _(
            "Accept 4 stablecoins (USDT, USDC, USD1, DAI) and gold-backed XAUT "
            "across 13 mainnet networks via Paymos Hosted Checkout."
        )
        visible = True
        version = __version__
        category = "PAYMENT"
        compatibility = "pretix>=2024.1.0"
        settings_links: list[tuple[str, str, dict[str, str]]] = []
        navigation_links: list[tuple[str, str, dict[str, str]]] = []

    def ready(self) -> None:
        from . import signals  # noqa: F401


PretixPluginMeta = PluginApp.PretixPluginMeta

__all__ = (
    "PluginApp",
    "PretixPluginMeta",
)
