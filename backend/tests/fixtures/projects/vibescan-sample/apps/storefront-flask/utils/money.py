"""Money helpers. This file is meant to be CLEAN: no scanner should flag it."""
from decimal import ROUND_HALF_UP, Decimal

CENT = Decimal("0.01")


def to_money(value: str | int | float) -> Decimal:
    return Decimal(str(value)).quantize(CENT, rounding=ROUND_HALF_UP)


def add_tax(amount: Decimal, rate_percent: Decimal) -> Decimal:
    return to_money(amount + amount * rate_percent / Decimal(100))


def split_evenly(total: Decimal, parts: int) -> list[Decimal]:
    if parts <= 0:
        raise ValueError("parts must be positive")
    share = to_money(total / parts)
    shares = [share] * parts
    shares[-1] = to_money(total - share * (parts - 1))
    return shares
