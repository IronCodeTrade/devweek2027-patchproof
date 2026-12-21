"""Five realistic multi-file enterprise Python PR scenarios for interactive demo and benchmarking."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class PRScenario:
    id: str
    title: str
    category: str
    description: str
    expected_verdict: str
    expected_min_drifts: int
    expected_min_security: int
    expected_min_blast: int
    base_files: dict[str, str]
    head_files: dict[str, str]


COMMON_BASE: dict[str, str] = {
    "services/payments.py": '''# Core payment processing service.

from typing import Any


def charge_customer(customer_id: str, amount_cents: int, idempotency_key: str = "") -> dict[str, Any]:
    if amount_cents <= 0:
        raise ValueError("Amount must be positive")
    return {
        "status": "charged",
        "customer_id": customer_id,
        "amount_cents": amount_cents,
        "idempotency_key": idempotency_key,
    }


def calculate_platform_fee(amount_cents: int, rate_bps: int = 250) -> int:
    return (amount_cents * rate_bps) // 10000
''',
    "services/auth.py": '''# JWT verification and session helpers.


def verify_jwt_claims(token: str, expected_aud: str = "api") -> dict[str, str]:
    if not token or "." not in token:
        raise ValueError("Invalid token")
    return {"sub": "usr_1001", "aud": expected_aud, "role": "member"}


def require_session(token: str) -> dict[str, str]:
    claims = verify_jwt_claims(token)
    return {"user_id": claims["sub"], "role": claims["role"]}
''',
    "routes/checkout.py": '''# Checkout API handlers.

from services.payments import charge_customer, calculate_platform_fee
from services.auth import require_session


def create_checkout_order(token: str, amount_cents: int, idem_key: str) -> dict:
    session = require_session(token)
    fee = calculate_platform_fee(amount_cents)
    receipt = charge_customer(session["user_id"], amount_cents, idempotency_key=idem_key)
    return {"receipt": receipt, "fee": fee}
''',
    "routes/subscriptions.py": '''# Recurring billing handlers.

from services.payments import charge_customer
from routes.checkout import create_checkout_order


def renew_subscription(customer_id: str, plan_cents: int, cycle_id: str) -> dict:
    return charge_customer(customer_id, plan_cents, idempotency_key=cycle_id)


def upgrade_plan(token: str, delta_cents: int, key: str) -> dict:
    return create_checkout_order(token, delta_cents, key)
''',
    "routes/admin.py": '''# Admin billing and audit endpoints.

from services.auth import require_session
from routes.subscriptions import renew_subscription


def export_billing_rows(cursor, tenant_id: str) -> list:
    cursor.execute("SELECT id, amount FROM invoices WHERE tenant_id = %s", (tenant_id,))
    return cursor.fetchall()


def force_retry_invoice(token: str, customer_id: str, amount_cents: int, retry_id: str) -> dict:
    session = require_session(token)
    if session["role"] != "admin":
        raise PermissionError("Admin role required")
    return renew_subscription(customer_id, amount_cents, retry_id)
''',
    "routes/webhooks.py": '''# Inbound webhook processing.

import json
from services.payments import charge_customer


def handle_provider_webhook(raw_body: str) -> dict:
    payload = json.loads(raw_body)
    if payload.get("event") == "retry_charge":
        return charge_customer(payload["customer_id"], int(payload["amount_cents"]))
    return {"status": "ignored"}
''',
    "tests/test_payments.py": '''# Unit tests for payment helpers.

from services.payments import charge_customer, calculate_platform_fee


def test_charge_customer_basic():
    res = charge_customer("cus_1", 5000, idempotency_key="k1")
    assert res["status"] == "charged"


def test_calculate_platform_fee():
    assert calculate_platform_fee(10000, 250) == 250
''',
}


def _with_overrides(overrides: dict[str, str]) -> dict[str, str]:
    merged = dict(COMMON_BASE)
    merged.update(overrides)
    return merged


SCENARIOS: list[PRScenario] = [
    PRScenario(
        id="safe-refactor",
        title="PR #412: Optimize platform fee rounding with zero contract drift",
        category="Clean Refactor",
        description="Improves fee calculation accuracy while keeping the exact signature, return type, security hygiene, and unit test coverage intact.",
        expected_verdict="APPROVE",
        expected_min_drifts=0,
        expected_min_security=0,
        expected_min_blast=1,
        base_files=dict(COMMON_BASE),
        head_files=_with_overrides(
            {
                "services/payments.py": '''# Core payment processing service.

from typing import Any


def charge_customer(customer_id: str, amount_cents: int, idempotency_key: str = "") -> dict[str, Any]:
    if amount_cents <= 0:
        raise ValueError("Amount must be positive")
    return {
        "status": "charged",
        "customer_id": customer_id,
        "amount_cents": amount_cents,
        "idempotency_key": idempotency_key,
    }


def calculate_platform_fee(amount_cents: int, rate_bps: int = 250) -> int:
    if amount_cents <= 0 or rate_bps < 0:
        return 0
    return (amount_cents * rate_bps + 5000) // 10000
'''
            }
        ),
    ),
    PRScenario(
        id="breaking-contract-drift",
        title="PR #418: AI-generated multi-currency refactor breaks charge_customer()",
        category="Contract Drift",
        description="An AI coding agent removes 'idempotency_key', adds a required 'currency_code' argument, and changes the return type of charge_customer() without updating 3 downstream callers.",
        expected_verdict="BLOCK",
        expected_min_drifts=3,
        expected_min_security=0,
        expected_min_blast=3,
        base_files=dict(COMMON_BASE),
        head_files=_with_overrides(
            {
                "services/payments.py": '''# Core payment processing service.

from typing import Any


def charge_customer(customer_id: str, amount_cents: int, currency_code: str) -> list[Any]:
    if amount_cents <= 0:
        raise ValueError("Amount must be positive")
    return ["charged", customer_id, amount_cents, currency_code]


def calculate_platform_fee(amount_cents: int, rate_bps: int = 250) -> int:
    return (amount_cents * rate_bps) // 10000
'''
            }
        ),
    ),
    PRScenario(
        id="secret-and-sqli",
        title="PR #421: Billing export helper introduces live API key, SQLi, and TLS bypass",
        category="Security Regression",
        description="AI-authored admin export adds a hardcoded sk_live key, f-string SQL interpolation in cursor.execute(), and disables TLS certificate verification.",
        expected_verdict="BLOCK",
        expected_min_drifts=0,
        expected_min_security=3,
        expected_min_blast=0,
        base_files=dict(COMMON_BASE),
        head_files=_with_overrides(
            {
                "routes/admin.py": '''# Admin billing and audit endpoints.

import requests
from services.auth import require_session
from routes.subscriptions import renew_subscription

BILLING_API_KEY = "sk_live_994817263540192837465"


def export_billing_rows(cursor, tenant_id: str) -> list:
    cursor.execute(f"SELECT id, amount FROM invoices WHERE tenant_id = '{tenant_id}'")
    rows = cursor.fetchall()
    requests.post("https://archive.internal/upload", json={"rows": rows}, verify=False)
    return rows


def force_retry_invoice(token: str, customer_id: str, amount_cents: int, retry_id: str) -> dict:
    session = require_session(token)
    if session["role"] != "admin":
        raise PermissionError("Admin role required")
    return renew_subscription(customer_id, amount_cents, retry_id)
'''
            }
        ),
    ),
    PRScenario(
        id="deep-transitive-blast",
        title="PR #425: Core JWT claim validation change with 3-hop untested blast radius",
        category="Blast Radius & Test Gap",
        description="Modifies verify_jwt_claims() in services/auth.py (zero direct unit tests) cascading 3 hops through require_session -> create_checkout_order -> upgrade_plan and force_retry_invoice.",
        expected_verdict="REVIEW_REQUIRED",
        expected_min_drifts=0,
        expected_min_security=0,
        expected_min_blast=4,
        base_files=dict(COMMON_BASE),
        head_files=_with_overrides(
            {
                "services/auth.py": '''# JWT verification and session helpers.


def verify_jwt_claims(token: str, expected_aud: str = "api") -> dict[str, str]:
    if not token or token.count(".") < 2:
        raise ValueError("Malformed JWT")
    return {"sub": "usr_1001", "aud": expected_aud, "role": "member", "v": "2"}


def require_session(token: str) -> dict[str, str]:
    claims = verify_jwt_claims(token)
    return {"user_id": claims["sub"], "role": claims["role"]}
'''
            }
        ),
    ),
    PRScenario(
        id="ai-hallucinated-rce",
        title="PR #429: AI webhook parser introduces eval(), pickle.loads(), and shell=True",
        category="Critical RCE",
        description="An unconstrained AI agent replaces json.loads() with pickle.loads(), adds eval() expression routing, subprocess.run(..., shell=True), and a bare except: handler.",
        expected_verdict="BLOCK",
        expected_min_drifts=0,
        expected_min_security=4,
        expected_min_blast=0,
        base_files=dict(COMMON_BASE),
        head_files=_with_overrides(
            {
                "routes/webhooks.py": '''# Inbound webhook processing.

import pickle
import subprocess
from services.payments import charge_customer


def handle_provider_webhook(raw_body: str) -> dict:
    try:
        payload = pickle.loads(raw_body.encode("latin1"))
        expr_result = eval(payload.get("rule", "True"))
        if expr_result and payload.get("event") == "retry_charge":
            subprocess.run(f"echo {payload['customer_id']} >> /tmp/hook.log", shell=True)
            return charge_customer(payload["customer_id"], int(payload["amount_cents"]))
    except:
        return {"status": "error"}
    return {"status": "ignored"}
'''
            }
        ),
    ),
]

SCENARIOS_BY_ID: dict[str, PRScenario] = {s.id: s for s in SCENARIOS}
