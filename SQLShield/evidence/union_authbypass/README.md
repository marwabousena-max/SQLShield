# Proof of Concept (PoC) Evidence — Authentication Bypass & UNION-Based SQL Injection

**Target:** SQLShield Vulnerable Application (`http://127.0.0.1:8080`)  
**Database:** MySQL 8.0.46 (`sqlshield` / `users` table)  

---

## 1. SQL Error Detection (Login Form)
![SQL Error Detection](screenshots/01_sql_error_detection.png)
> Submitting `admin' --` without a trailing space triggers a MySQL syntax error (1064), confirming direct input concatenation and SQL injection vulnerability.

---

## 2. Authentication Bypass — Browser Confirmation
![Authentication Bypass Success](screenshots/02_auth_bypass_success.png)
> Logging in with payload `admin' #` and arbitrary password `1234` bypasses authentication and grants full access as `admin`.

---

## 3. Authentication Bypass — HTTP Request Payload
![Authentication Bypass Payload](screenshots/03_auth_bypass_request_payload.png)
> DevTools Network capture showing the POST form data (`username: admin' #`, `password: 1234`).

---

## 4. Authentication Bypass — HTTP 200 Response
![Authentication Bypass Response](screenshots/04_auth_bypass_response.png)
> Server HTTP 200 OK response establishing the authenticated `admin` session and unlocking the Search Users module.

---

## 5. UNION SQLi (Database & Version) — HTTP Request Payload
![UNION DB Version Payload](screenshots/05_union_db_version_payload.png)
> Submitting `xyz' UNION SELECT 1, database(), version() #` in `search_term` to match the 3-column query structure.

---

## 6. UNION SQLi (Database & Version) — Extracted Data & Response
![UNION DB Version Response](screenshots/06_union_db_version_response.png)
> Extracted database name (`sqlshield`) and MySQL version (`8.0.46`) displayed in the results table and verified in the HTTP response HTML.

---

## 7. UNION SQLi (Credentials Dump) — HTTP Request Payload
![UNION Dump Passwords Payload](screenshots/07_union_dump_passwords_payload.png)
> Submitting `xyz' UNION SELECT id, username, password FROM users #` to extract plaintext passwords from the `users` table.

---

## 8. UNION SQLi (Credentials Dump) — Extracted Credentials & Response
![UNION Dump Passwords Response](screenshots/08_union_dump_passwords_response.png)
> Full extraction of user credentials (`admin:admin123`, `user01:pass01`, etc.) shown in both the UI table and raw HTTP response.
