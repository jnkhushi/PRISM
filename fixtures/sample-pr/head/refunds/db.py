"""Refund storage helpers (fixture code: intentionally insecure, never imported or run)."""

import pickle


def load_cache(data: bytes) -> dict:
    # Pre-existing issue: this line is unchanged by the sample pull request.
    return pickle.loads(data)


def save_cache(cache: dict) -> bytes:
    return pickle.dumps(cache)
