# WAF Defence Evidence — SQLShield (ModSecurity + OWASP CRS)

## 1. Architecture
- **WAF Image:** `owasp/modsecurity-crs:apache` (ModSecurity v2.9.16 + OWASP CRS v4.31.0)
- **Container Name:** `sqlshield-waf`
- **Exposed Endpoint:** `http://127.0.0.1:8084` (reverse-proxying `http://secure:80`)
- **Rule Engine Mode:** `On` (`BLOCKING_PARANOIA=1`)
- **Custom Rule File:** `../../waf/REQUEST-900-CUSTOM-SQLI.conf`

## 2. Custom Rules Implemented
1. **Rule `100100` (Phase 2 — Request Body/Args SQLi Virtual Patch):**
   - Inspects `ARGS:username`, `ARGS:password` and `ARGS:search_term` for SQL injection indicators (`'`, `--`, `#`, `/*`, `*/`, `UNION SELECT`, `SLEEP(`, `BENCHMARK(`, tautologies such as `OR 1=1`, and `AND SUBSTRING(`).
   - **Action:** `deny,status:403,log`, tagged `SQLShield`, `CWE-89`, `OWASP_A03`, severity `CRITICAL`.
   - **Rationale:** Stops SQLi payloads at the HTTP reverse-proxy edge before they ever reach PHP/MySQL, providing defense-in-depth alongside prepared statements, allow-list validation, and the least-privilege `secureuser` database account.
2. **Rule `100101` (Phase 1 — Local Loopback Host Header Allowance):**
   - Allows `Host: 127.0.0.1:8084` (required by the isolated localhost lab scope) by removing CRS rule `920350` (numeric IP host warning) without weakening SQLi detection.

## 3. Verification Summary
- **Valid Login (`admin` / `admin123`) via WAF (`http://127.0.0.1:8084/`):** `HTTP 200 OK` (`Login successful.`)
- **SQLi Auth Bypass (`admin' #`) via WAF (`http://127.0.0.1:8084/`):** `HTTP 403 Forbidden` (intercepted by Rule `100100`; see `waf_audit_sample.log`).