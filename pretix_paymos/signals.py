"""pretix signal receivers registering :class:`PaymosPaymentProvider`."""

from __future__ import annotations

from typing import Any

from .payment import PaymosPaymentProvider

try:  # pragma: no cover - active inside real Django / pretix deployments
    from django.dispatch import receiver
    from pretix.base.signals import register_payment_providers

    @receiver(register_payment_providers, dispatch_uid="payment_paymos")
    def register_payment_provider(sender: Any, **kwargs: Any) -> type[PaymosPaymentProvider]:
        del sender, kwargs
        return PaymosPaymentProvider

except ImportError:

    def register_payment_provider(sender: Any = None, **kwargs: Any) -> type[PaymosPaymentProvider]:
        """Return :class:`PaymosPaymentProvider` for pretix ``register_payment_providers``."""
        del sender, kwargs
        return PaymosPaymentProvider


__all__ = ("register_payment_provider",)
