"""Automated SQL Injection & WAF verification test suite for SQLShield (P14).

Covers Objective O5:
- 2 valid input test cases (login + search)
- 11 SQL injection attack cases (Auth Bypass, Error-based, UNION, Boolean Blind,
  Time Blind, Password-field injection)
Verified against three targets:
1. Vulnerable App (http://127.0.0.1:8080) -> 100% of attacks succeed/leak
2. Secure App Direct (http://127.0.0.1:8083) -> 0% of attacks succeed
3. Secure App + ModSecurity WAF (http://127.0.0.1:8084) -> 0% succeed (all attacks blocked HTTP 403)
"""

import os
import time
import pytest
import requests

VULN_URL = os.getenv("SQLSHIELD_VULN_URL", "http://127.0.0.1:8080/")
SECURE_DIRECT_URL = os.getenv("SQLSHIELD_SECURE_URL", "http://127.0.0.1:8083/")
SECURE_WAF_URL = os.getenv("SQLSHIELD_WAF_URL", "http://127.0.0.1:8084/")

REQUEST_TIMEOUT = 10


def _login(base_url: str, username: str, password: str) -> tuple[requests.Session, requests.Response, float]:
    """Submit a login POST request and return (session, response, elapsed_seconds)."""
    session = requests.Session()
    start = time.monotonic()
    resp = session.post(
        base_url,
        data={"username": username, "password": password, "login": "1"},
        timeout=REQUEST_TIMEOUT,
    )
    elapsed = time.monotonic() - start
    return session, resp, elapsed


def _authenticated_search(base_url: str, search_term: str) -> requests.Response:
    """Log in with valid credentials, then submit a search POST request."""
    session, login_resp, _ = _login(base_url, "admin", "admin123")
    assert login_resp.status_code == 200
    assert "Login successful" in login_resp.text
    return session.post(
        base_url,
        data={"search_term": search_term, "search": "1"},
        timeout=REQUEST_TIMEOUT,
    )


# ==============================================================================
# VALID INPUT TEST CASES (2 CASES)
# ==============================================================================


@pytest.mark.parametrize("target_name,base_url", [
    ("vulnerable", VULN_URL),
    ("secure_direct", SECURE_DIRECT_URL),
    ("secure_waf", SECURE_WAF_URL),
])
def test_tc01_valid_login(target_name: str, base_url: str) -> None:
    """TC01 (Valid): Legitimate credentials succeed on all targets."""
    _, resp, _ = _login(base_url, "admin", "admin123")
    assert resp.status_code == 200
    assert "Login successful" in resp.text
    assert "Search Users" in resp.text


@pytest.mark.parametrize("target_name,base_url", [
    ("vulnerable", VULN_URL),
    ("secure_direct", SECURE_DIRECT_URL),
    ("secure_waf", SECURE_WAF_URL),
])
def test_tc02_valid_search(target_name: str, base_url: str) -> None:
    """TC02 (Valid): Legitimate authenticated search returns matching user without SQL errors."""
    resp = _authenticated_search(base_url, "user01")
    assert resp.status_code == 200
    assert "user01@example.com" in resp.text
    assert "SQL Error:" not in resp.text


# ==============================================================================
# ATTACK PAYLOAD TEST CASES
# ==============================================================================

AUTH_BYPASS_PAYLOADS = [
    pytest.param("admin' #", id="TC03_auth_bypass_hash_comment"),
    pytest.param("admin' -- ", id="TC04_auth_bypass_dash_comment"),
    pytest.param("' OR '1'='1' -- ", id="TC05_auth_bypass_or_tautology"),
]


@pytest.mark.parametrize("payload", AUTH_BYPASS_PAYLOADS)
def test_auth_bypass_vulnerable_succeeds(payload: str) -> None:
    """TC03-TC05 (Attack on Vulnerable): Auth bypass payloads log in without valid password."""
    _, resp, _ = _login(VULN_URL, payload, "wrong_password")
    assert resp.status_code == 200
    assert "Login successful" in resp.text
    assert "Search Users" in resp.text


@pytest.mark.parametrize("payload", AUTH_BYPASS_PAYLOADS)
def test_auth_bypass_secure_direct_blocked(payload: str) -> None:
    """TC03-TC05 (Attack on Secure Direct): Auth bypass is rejected by allow-list & prepared statement."""
    _, resp, _ = _login(SECURE_DIRECT_URL, payload, "wrong_password")
    assert resp.status_code == 200
    assert "Login successful" not in resp.text
    assert "Search Users" not in resp.text
    assert "Invalid input." in resp.text


@pytest.mark.parametrize("payload", AUTH_BYPASS_PAYLOADS)
def test_auth_bypass_waf_blocked(payload: str) -> None:
    """TC03-TC05 (Attack on Secure + WAF): ModSecurity custom rule blocks auth bypass with 403."""
    _, resp, _ = _login(SECURE_WAF_URL, payload, "wrong_password")
    assert resp.status_code == 403
    assert "Login successful" not in resp.text


def test_tc06_error_based_probe_vulnerable_leaks() -> None:
    """TC06 (Attack on Vulnerable): Unclosed quote triggers verbose MySQL syntax error (1064)."""
    _, resp, _ = _login(VULN_URL, "admin' --", "x")
    assert resp.status_code == 200
    assert "SQL Error:" in resp.text
    assert "1064" in resp.text


def test_tc06_error_based_probe_secure_direct_blocked() -> None:
    """TC06 (Attack on Secure Direct): No SQL syntax error is triggered or leaked."""
    _, resp, _ = _login(SECURE_DIRECT_URL, "admin' --", "x")
    assert resp.status_code == 200
    assert "SQL Error:" not in resp.text
    assert "1064" not in resp.text
    assert "Invalid input." in resp.text


def test_tc06_error_based_probe_waf_blocked() -> None:
    """TC06 (Attack on Secure + WAF): ModSecurity blocks syntax probe with HTTP 403."""
    _, resp, _ = _login(SECURE_WAF_URL, "admin' --", "x")
    assert resp.status_code == 403
    assert "SQL Error:" not in resp.text


UNION_PAYLOADS = [
    pytest.param(
        "xyz' UNION SELECT 1, database(), version() #",
        "sqlshield",
        id="TC07_union_extract_db_and_version",
    ),
    pytest.param(
        "xyz' UNION SELECT id, username, password FROM users #",
        "admin123",
        id="TC08_union_dump_plaintext_passwords",
    ),
    pytest.param(
        "xyz' UNION SELECT 1, table_name, table_schema FROM information_schema.tables WHERE table_schema='sqlshield' #",
        "users",
        id="TC09_union_extract_schema_tables",
    ),
]


@pytest.mark.parametrize("payload,expected_leak", UNION_PAYLOADS)
def test_union_sqli_vulnerable_leaks(payload: str, expected_leak: str) -> None:
    """TC07-TC09 (Attack on Vulnerable): UNION SELECT extracts database metadata and credentials."""
    resp = _authenticated_search(VULN_URL, payload)
    assert resp.status_code == 200
    assert expected_leak in resp.text


@pytest.mark.parametrize("payload,expected_leak", UNION_PAYLOADS)
def test_union_sqli_secure_direct_blocked(payload: str, expected_leak: str) -> None:
    """TC07-TC09 (Attack on Secure Direct): UNION payload fails allow-list validation with zero leak."""
    resp = _authenticated_search(SECURE_DIRECT_URL, payload)
    assert resp.status_code == 200
    assert "Invalid search input." in resp.text
    if expected_leak == "admin123":
        assert "admin123" not in resp.text
    assert "Search Results" not in resp.text


@pytest.mark.parametrize("payload,expected_leak", UNION_PAYLOADS)
def test_union_sqli_waf_blocked(payload: str, expected_leak: str) -> None:
    """TC07-TC09 (Attack on Secure + WAF): ModSecurity blocks UNION SELECT with HTTP 403."""
    resp = _authenticated_search(SECURE_WAF_URL, payload)
    assert resp.status_code == 403
    assert "Search Results" not in resp.text


def test_tc10_blind_boolean_true_vulnerable_succeeds() -> None:
    """TC10 (Attack on Vulnerable): Boolean-based blind TRUE condition extracts admin session."""
    _, resp, _ = _login(VULN_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    assert resp.status_code == 200
    assert "Login successful" in resp.text


def test_tc10_blind_boolean_true_secure_direct_blocked() -> None:
    """TC10 (Attack on Secure Direct): Boolean-based blind TRUE condition is rejected."""
    _, resp, _ = _login(SECURE_DIRECT_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    assert resp.status_code == 200
    assert "Login successful" not in resp.text
    assert "Invalid input." in resp.text


def test_tc10_blind_boolean_true_waf_blocked() -> None:
    """TC10 (Attack on Secure + WAF): ModSecurity blocks Boolean-based blind SQLi with HTTP 403."""
    _, resp, _ = _login(SECURE_WAF_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    assert resp.status_code == 403


def test_tc11_blind_boolean_oracle_vulnerable_leaks() -> None:
    """TC11 (Attack on Vulnerable): TRUE vs FALSE payloads produce distinguishable oracle responses."""
    _, resp_true, _ = _login(VULN_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    _, resp_false, _ = _login(VULN_URL, "admin' AND SUBSTRING(database(),1,1)='z' -- -", "x")
    assert "Login successful" in resp_true.text
    assert "Invalid username or password." in resp_false.text


def test_tc11_blind_boolean_oracle_secure_direct_blocked() -> None:
    """TC11 (Attack on Secure Direct): TRUE vs FALSE blind payloads produce identical rejection."""
    _, resp_true, _ = _login(SECURE_DIRECT_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    _, resp_false, _ = _login(SECURE_DIRECT_URL, "admin' AND SUBSTRING(database(),1,1)='z' -- -", "x")
    assert "Invalid input." in resp_true.text
    assert "Invalid input." in resp_false.text
    assert "Login successful" not in resp_true.text


def test_tc11_blind_boolean_oracle_waf_blocked() -> None:
    """TC11 (Attack on Secure + WAF): ModSecurity blocks both blind oracle probes with HTTP 403."""
    _, resp_true, _ = _login(SECURE_WAF_URL, "admin' AND SUBSTRING(database(),1,1)='s' -- -", "x")
    _, resp_false, _ = _login(SECURE_WAF_URL, "admin' AND SUBSTRING(database(),1,1)='z' -- -", "x")
    assert resp_true.status_code == 403
    assert resp_false.status_code == 403


def test_tc12_blind_time_based_vulnerable_delays() -> None:
    """TC12 (Attack on Vulnerable): Time-based SLEEP(3) injects measurable >= 2.8s DB delay."""
    _, resp, elapsed = _login(VULN_URL, "admin' AND SLEEP(3) -- -", "x")
    assert resp.status_code == 200
    assert elapsed >= 2.8


def test_tc12_blind_time_based_secure_direct_no_delay() -> None:
    """TC12 (Attack on Secure Direct): SLEEP(3) is rejected immediately (< 1.0s) without execution."""
    _, resp, elapsed = _login(SECURE_DIRECT_URL, "admin' AND SLEEP(3) -- -", "x")
    assert resp.status_code == 200
    assert "Invalid input." in resp.text
    assert elapsed < 1.0


def test_tc12_blind_time_based_waf_blocked_no_delay() -> None:
    """TC12 (Attack on Secure + WAF): ModSecurity blocks SLEEP(3) immediately (< 1.0s) with 403."""
    _, resp, elapsed = _login(SECURE_WAF_URL, "admin' AND SLEEP(3) -- -", "x")
    assert resp.status_code == 403
    assert elapsed < 1.0


# ==============================================================================
# TC13 - SQLi in the PASSWORD field (second injection point in the login form)
# ==============================================================================

PASSWORD_PAYLOAD = "' OR '1'='1"


def test_tc13_password_field_sqli_vulnerable_succeeds() -> None:
    """TC13 (Attack on Vulnerable): tautology in the password field bypasses authentication."""
    _, resp, _ = _login(VULN_URL, "admin", PASSWORD_PAYLOAD)
    assert resp.status_code == 200
    assert "Login successful" in resp.text


def test_tc13_password_field_sqli_secure_direct_blocked() -> None:
    """TC13 (Attack on Secure Direct): prepared statement + hash compare reject the payload."""
    _, resp, _ = _login(SECURE_DIRECT_URL, "admin", PASSWORD_PAYLOAD)
    assert resp.status_code == 200
    assert "Login successful" not in resp.text
    assert "Invalid username or password." in resp.text


def test_tc13_password_field_sqli_waf_blocked() -> None:
    """TC13 (Attack on Secure + WAF): custom rule 100100 inspects ARGS:password and returns 403."""
    _, resp, _ = _login(SECURE_WAF_URL, "admin", PASSWORD_PAYLOAD)
    assert resp.status_code == 403
    assert "Login successful" not in resp.text

