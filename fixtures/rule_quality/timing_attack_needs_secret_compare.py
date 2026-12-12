"""Regression fixture: timing-attack candidates need a secret-dependent
comparison, not a hashed lookup.

FastPlay bug: the 'Timing attack' known-gap uses
    indicators = ['== ']
    context    = ['password', 'token', 'hmac', 'compare']
and matches against the SNIPPET TEXT of unrelated findings. A snippet
containing `WHERE token_hash = :h` matches both '== ' (from the surrounding
code) and 'token', producing a candidate whose recommended fix
(hmac.compare_digest) is inapplicable — the code compares SHA-256 hashes in
the database, not raw secrets in application code.

Observed on Maharlika: 5 candidates, all `WHERE token_hash = <value>`,
count field said 21. Zero were real timing vulnerabilities.

This fixture asserts the CORRECT behaviour: hashed lookups are not
timing-attack candidates; a raw secret comparison IS.
"""
import hashlib
import hmac


def hash_token(token: str) -> str:
    """One-way hash for storage. A dump is not a leak."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def lookup_by_hash(session, token_hash):
    """Hashed DB lookup. NOT a timing-attack candidate."""
    return session.execute(
        select_where("token_hash == :h", token_hash)
    )


def select_where(clause, value):
    return (clause, value)


def verify_password_raw(stored: str, provided: str) -> bool:
    """Raw secret comparison with == — a REAL timing-attack candidate."""
    return stored == provided


def verify_password_safe(stored: str, provided: str) -> bool:
    """Constant-time comparison. Must NOT be flagged."""
    return hmac.compare_digest(stored, provided)
