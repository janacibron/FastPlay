"""Rule-quality regression tests for FastPlay (part 2b: R4, R5).

  R4  'Timing attack' candidates fire on hashed lookups (no secret compare)
  R5  'HTTP without TLS' fires on loopback/localhost dev configuration

Run:  python -m pytest tests/test_rule_quality_r45.py -v
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from fastplay_memory import analyze_with_ast, analyze_file  # noqa: E402

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures" / "rule_quality"


def _matches_for(name):
    _info, matches = analyze_file(FIXTURES / name)
    return matches


class TestR4TimingAttack:
    """Timing-attack candidates require a secret-dependent comparison.

    The old known-gap matcher used indicators=['== '] with
    context=['password','token','hmac','compare'] against unrelated snippets,
    so `WHERE token_hash = :h` (a hashed lookup) produced candidates whose
    recommended fix (hmac.compare_digest) was inapplicable. Pattern 59 now
    detects the real shape via AST.
    """

    HASHED_LOOKUP = (
        "def lookup_by_hash(session, token_hash):\n"
        "    return session.execute(\n"
        "        select(T).where(T.token_hash == token_hash)\n"
        "    )\n"
    )

    RAW_SECRET_COMPARE = (
        "def verify_password_raw(stored_password, provided_password):\n"
        "    return stored_password == provided_password\n"
    )

    CONSTANT_TIME_COMPARE = (
        "import hmac\n"
        "def verify_safe(stored, provided):\n"
        "    return hmac.compare_digest(stored, provided)\n"
    )

    def test_hashed_lookup_is_not_a_timing_candidate(self):
        """WHERE token_hash = :h is a hashed lookup, not a secret compare."""
        findings = analyze_with_ast(self.HASHED_LOOKUP, "app/services/sessions.py")
        assert 59 not in findings, (
            "Pattern 59 fired on a hashed lookup. It must require a raw "
            "secret-dependent comparison."
        )

    def test_raw_secret_comparison_is_a_timing_candidate(self):
        """A raw == on a secret-named value IS the shape to catch."""
        findings = analyze_with_ast(self.RAW_SECRET_COMPARE, "app/api/auth.py")
        assert 59 in findings, (
            "Pattern 59 missed a raw secret comparison."
        )

    def test_constant_time_comparison_is_not_flagged(self):
        """hmac.compare_digest is the fix, not a finding."""
        findings = analyze_with_ast(self.CONSTANT_TIME_COMPARE, "app/api/auth.py")
        assert 59 not in findings, (
            "Pattern 59 fired on hmac.compare_digest — the recommended fix."
        )


class TestR5HttpWithoutTls:
    def test_loopback_dev_url_is_not_flagged(self):
        """A loopback dev default is not a production TLS absence."""
        m = _matches_for("http_tls_skips_loopback.py")
        bad = [x for x in m
               if x.name == "HTTP without TLS" and "LOOPBACK" in x.snippet]
        assert not bad, f"Fired on loopback: {len(bad)}x"

    def test_localhost_cors_origin_is_not_flagged(self):
        """A localhost CORS origin is dev configuration."""
        m = _matches_for("http_tls_skips_loopback.py")
        bad = [x for x in m
               if x.name == "HTTP without TLS" and "localhost" in x.snippet]
        assert not bad, f"Fired on localhost: {len(bad)}x"

    def test_public_http_url_is_flagged(self):
        """A public plaintext URL must still be flagged."""
        m = _matches_for("http_tls_skips_loopback.py")
        good = [x for x in m
                if x.name == "HTTP without TLS" and "api.example.com" in x.snippet]
        assert good, "Missed a public http:// URL."


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))
