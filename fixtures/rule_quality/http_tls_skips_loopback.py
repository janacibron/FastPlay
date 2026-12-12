"""Regression fixture: HTTP-without-TLS must not fire on loopback dev config.

FastPlay bug: pattern 41 fires on ANY string literal starting with 'http://'.
Observed on Maharlika:
  - demo_e2e.py:  default BASE = loopback host, port 8000  (dev harness)
  - main.py:      CORS allow_origins=["http://localhost:5173"]  (dev frontend)

Both are development configuration. The application already enforces HTTPS
in production via TransportSecurityMiddleware (REQUIRE_HTTPS).

This fixture asserts the CORRECT behaviour: loopback/localhost dev URLs are
not 'HTTP without TLS' findings; a public http:// URL IS.
"""
import sys

import httpx


# --- Must NOT be flagged (loopback / localhost dev config) ---

DEV_BASE = sys.argv[1] if len(sys.argv) > 1 else "http://LOOPBACK:8000"

CORS_ORIGINS = ["http://localhost:5173"]

LOCAL_DOC_URL = "http://localhost/docs"


# --- SHOULD be flagged (public plaintext URL) ---

PUBLIC_API = "http://api.example.com/v1/records"
