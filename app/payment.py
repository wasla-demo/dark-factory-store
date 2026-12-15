"""One payment method, deterministic, no network.

Tokens:
  tok_ok_*        approved
  tok_declined    declined by the issuer
  anything else   approved, as long as the amount is within the limit
"""

import hashlib
from dataclasses import dataclass

from .settings import get_settings

DECLINED_TOKEN = "tok_declined"


@dataclass(frozen=True)
class PaymentResult:
    approved: bool
    reference: str | None
    reason: str | None


def charge(amount_cents: int, card_token: str) -> PaymentResult:
    settings = get_settings()

    if amount_cents <= 0:
        return PaymentResult(False, None, "invalid_amount")
    if card_token == DECLINED_TOKEN:
        return PaymentResult(False, None, "card_declined")
    if amount_cents > settings.payment_max_cents:
        return PaymentResult(False, None, "amount_over_limit")

    digest = hashlib.sha256(f"{card_token}:{amount_cents}".encode()).hexdigest()[:16]
    return PaymentResult(True, f"pay_{digest}", None)
