"""Refund service (fixture code: intentionally insecure, never imported or run)."""


def refund_total(amounts: list[int]) -> int:
    return sum(amount for amount in amounts if amount > 0)
