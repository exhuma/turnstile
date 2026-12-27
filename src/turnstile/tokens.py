"""
Secrets that are shown once and stored only as a hash.
"""

import hashlib
import secrets


def new_token(prefix: str) -> str:
    """
    Return a random token.

    *prefix* tells people and secret scanners what a leaked token opens.
    """
    return f"{prefix}_{secrets.token_urlsafe(32)}"


def hash_token(token: str) -> str:
    """
    Return the hash to store and to look the token up by.

    A plain hash is enough here, because the tokens are random and long.
    """
    return hashlib.sha256(token.encode()).hexdigest()
