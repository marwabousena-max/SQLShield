# SQLShield — Final Project Report

**Project:** SQLShield — SQL Injection Demonstration, Exploitation, and Mitigation  
**Course/project:** CET231 Cybersecurity Project  
**Team contribution covered here:** Raghd — Evidence, CVSS, and reporting  
**Assessment date represented by supplied evidence:** 17 December 2026

---

## Abstract

SQLShield is an isolated PHP/MySQL web application lab built to demonstrate how SQL injection can compromise authentication and expose database contents. The project compares three configurations: a deliberately vulnerable application, a secured application, and the secured application placed behind a ModSecurity WAF with OWASP Core Rule Set (CRS). The evidence includes manual proof-of-concept captures, sqlmap output, WAF audit output, least-privilege database grants, and a repeatable pytest suite.

The supplied test evidence records two runs of 39 tests each, with all tests passing in both runs. The test summary reports that all 11 attack scenarios succeeded against the vulnerable target and were blocked by both the secure-direct and secure-plus-WAF targets, while valid login and search behavior remained functional. This demonstrates the expected contrast within the recorded lab environment.

## 1. Introduction

SQL injection (SQLi) occurs when application input is incorporated into an SQL command in a way that allows the input to alter the command's intended structure. In SQLShield, the vulnerable login and search handlers build SQL strings using direct interpolation of submitted values. This allows crafted input to change the query logic.

The project goals are to:

1. Demonstrate SQL injection in a controlled vulnerable application.
2. Record authentication bypass, UNION-based extraction, and blind SQLi evidence.
3. implement and test mitigations in a secure application.
4. Add a ModSecurity WAF as an additional defensive layer.
5. Compare vulnerable and protected behavior using repeatable tests.
6. Preserve evidence integrity and assess the vulnerability using CVSS v3.1.

## 2. Scope and environment

The repository contains a Docker Compose environment with PHP/Apache application containers and a MySQL 8.0 database. The services are connected through an internal Docker bridge network.

| Component | Configuration in supplied project |
|---|---|
| Vulnerable application | `app/vulnerable/`, host endpoint `127.0.0.1:8080` |
| Secure application | `app/secure/`, host endpoint `127.0.0.1:8083` |
| WAF | `owasp/modsecurity-crs:apache`, host endpoint `127.0.0.1:8084` |
| Database | MySQL 8.0, database `sqlshield` |
| Test framework | pytest 8.3.5 and requests 2.32.3 |
| Recorded test runtime | Python 3.13.14 on Windows |
| Seed data | `database/init.sql` defines admin plus user01–user49 (50 accounts total) |

The Compose file publishes the three web endpoints on loopback addresses only. The database has no published host port in the supplied Compose configuration. This is an educational lab and should remain isolated.

## 3. Vulnerable application

The vulnerable login handler constructs a query by concatenating the submitted username and password into the SQL statement. The search handler similarly inserts the search term into a `LIKE` query. As a result, attacker-controlled characters can terminate string literals, append SQL operators or UNION clauses, and change the query's meaning.

The vulnerable application also returns database syntax errors in its response. These errors provide additional information about query processing and help an attacker refine payloads.

The vulnerable behavior is intentionally retained only to support controlled testing. It must not be used as a production application.

## 4. Attack evidence and findings

### 4.1 Authentication bypass

The evidence folder `evidence/union_authbypass/` contains screenshots and a walkthrough. It records a login bypass using a comment-based payload, together with the submitted request and successful response. The automated tests also exercise multiple authentication-bypass payload variants.

**Observed impact:** an unauthenticated request can obtain an authenticated application session in the vulnerable version.

### 4.2 Error-based SQL injection

The supplied PoC notes record that an unclosed quote in the login parameter triggers a MySQL syntax error (1064), and the vulnerable application displays the error text. The secure implementation returns a generic validation/authentication error rather than exposing the SQL error.

**Observed impact:** database error disclosure reveals implementation details and assists attack development.

### 4.3 UNION-based SQL injection

The UNION PoC screenshots document extraction of the current database name and MySQL version, followed by extraction of user-table fields. The automated tests cover database/version, user data, and schema/table metadata payloads.

**Observed impact:** unauthorized disclosure of database metadata and user records. The evidence notes that the vulnerable seed dataset stores demonstration passwords in plaintext.

### 4.4 Blind SQL injection

The `evidence/blind_sqli/` directory contains Boolean-based and time-based evidence. The manual evidence compares true and false conditions, and the sqlmap log identifies a time-based blind injection point in the `username` POST parameter. The log records discovery of the `sqlshield` database and extraction of rows from the `users` table.

**Observed impact:** information can be inferred or extracted even when the application does not directly display query results.

**Dataset caveat:** the sqlmap log reports 31 extracted rows, whereas the current `database/init.sql` contains 50 seeded accounts. These artifacts therefore represent different database snapshots or runs. This report does not claim that the sqlmap log dumped the current 50-account seed in full.

## 5. Secure implementation and mitigations

The secure application in `app/secure/index.php` applies several controls:

- **Prepared statements:** login and search values are passed as bound parameters instead of being concatenated into SQL text.
- **Allow-list validation:** usernames are restricted to letters, digits, and underscores; search input is restricted to a defined character set and length.
- **Password verification compatibility:** the code supports bcrypt hashes and legacy plaintext seed values using `password_verify` for hashes and `hash_equals` for legacy values. The migration utility is present in `app/migrate_passwords.php`; production systems should store only salted password hashes and complete migration before deployment.
- **Session protection:** successful login regenerates the session ID; logout destroys the session.
- **Output escaping:** displayed values are passed through `htmlspecialchars`.
- **Least-privilege database account:** the evidence file `evidence/least-privilege-grants.txt` records `secureuser` with `USAGE` globally and `SELECT` on `sqlshield.users`.

The current SQL seed file creates the `secureuser` account and grants SELECT on the users table. This is a narrower permission set than a general database administrator account.

## 6. Web Application Firewall

The WAF service uses ModSecurity with OWASP CRS. The custom rules are defined in `waf/REQUEST-900-CUSTOM-SQLI.conf`.

- Rule `100100` inspects the `username`, `password`, and `search_term` request arguments for common SQLi indicators and denies matching requests with HTTP 403.
- Rule `100101` removes CRS rule `920350` for the lab's numeric loopback Host header. It is a local environment compatibility rule, not an SQLi protection rule.

The WAF evidence README records a valid login returning HTTP 200 and a sample SQLi authentication-bypass request returning HTTP 403. The sample audit log identifies rule `100100`, the matched parameter, and the blocking action.

A WAF pattern rule is not a substitute for secure query construction. It may produce false positives and can miss payload variants; prepared statements and server-side validation remain the primary controls.

## 7. Automated testing and results

The test suite is in `tests/test_sqlshield.py`. It checks valid login and search as well as attack behavior against three targets: vulnerable, secure-direct, and secure-plus-WAF.

The recorded summary in `evidence/tests/before_after_report.md` reports:

| Target | Attack scenarios | Attack successes/leaks | Attack success rate | Attacks blocked | Valid input checks |
|---|---:|---:|---:|---:|---:|
| Vulnerable | 11 | 11 | 100% | 0 | 2/2 |
| Secure (direct) | 11 | 0 | 0% | 11 | 2/2 |
| Secure + WAF | 11 | 0 | 0% | 11 | 2/2 |

The pytest suite has 39 parameterized test executions per run: 6 valid-input executions (login and search against each target) and 33 attack-test executions (11 attack scenarios against each target).

| Recorded run | Result |
|---|---|
| Run 1 | 39 passed |
| Run 2 | 39 passed |
| Comparison | Identical outcomes: YES |

The test script and JUnit XML outputs are retained in `evidence/tests/`. A passing test means the test's expected behavior occurred: for the vulnerable target, the exploit succeeded; for the secure targets, the attack was rejected. Therefore, “39 passed” is not a claim that the vulnerable application is secure.

## 8. CVSS v3.1 severity assessment

The SQL injection finding is assessed at **8.2 High**, with vector:

`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`

The rationale is:

- Network-reachable HTTP input, low attack complexity, no privileges, and no user interaction are assumed for the vulnerable endpoint.
- Confidentiality is High because the supplied evidence demonstrates extraction of user records and plaintext demonstration passwords.
- Integrity is Low because authentication bypass is demonstrated, but unauthorized modification of database records is not shown.
- Availability is None because service disruption is not demonstrated.
- Scope is Unchanged for this assessment.

The actual Compose configuration binds the web ports to localhost. The score is a severity assessment of the vulnerability class under the stated network-reachable assumption; it does not mean the supplied local deployment is publicly exposed. The full metric rationale is in `docs/CVSS_Assessment.md`.

## 9. Evidence integrity and SHA-256

The evidence package includes:

- UNION/authentication-bypass screenshots and PoC notes.
- Blind-SQLi screenshots, sqlmap logs, session database, and extracted CSV.
- WAF custom configuration, explanatory README, and audit sample.
- Least-privilege grant output and baseline SQL dump.
- Two pytest console outputs and JUnit XML files.
- Before/after test summary and original test-artifact hash list.

A consolidated SHA-256 manifest is provided at `evidence/reports/SHA256SUMS.txt`. The companion `verify_hashes.py` recalculates each listed file's digest and reports any missing or modified file. SHA-256 provides an integrity check: it helps detect changes after the manifest is created, but it does not prove that the original evidence is genuine or that the test environment was uncompromised.

## 10. Limitations

1. Testing was performed in a local Docker lab, not against a production deployment.
2. The evidence demonstrates SQLi read access and authentication bypass; it does not demonstrate database record modification or denial of service.
3. The sqlmap dump's 31-row count differs from the current seed script's 50 accounts, so the artifacts should be treated as different snapshots.
4. The secure login code retains compatibility with legacy plaintext seed passwords. The migration script should be run and verified, and legacy plaintext support removed, before any production use.
5. The custom WAF rule uses pattern matching and is only an additional layer. It is not a complete SQLi defense.
6. No independent external security audit is included in the supplied repository.

## 11. Conclusion

The supplied evidence demonstrates the risk of constructing SQL statements through direct string concatenation. In the vulnerable version, the recorded attacks bypass authentication, expose SQL errors, extract database information and user records, and exploit blind injection behavior. In the tested secure version, prepared statements, input allow-listing, session controls, output escaping, and a restricted database account prevent the tested injection payloads from succeeding. The WAF adds another blocking layer and produces auditable HTTP 403 responses for the tested payloads.

Both recorded automated runs passed all 39 tests with identical outcomes. The project therefore meets its demonstrated comparison objective in the supplied lab environment. Before presenting or deploying the project, the team should retain the stated dataset caveat, keep the lab isolated, and ensure all evidence files remain unchanged after hashing.

## 12. Raghd contribution summary

Raghd's assigned responsibilities are represented by the following deliverables:

- CVSS v3.1 assessment and metric justification: `docs/CVSS_Assessment.md`.
- Consolidated SHA-256 evidence integrity manifest and verifier: `evidence/reports/`.
- Project setup, execution, and evidence instructions: `README.md`.
- Consolidated technical findings, mitigations, test results, limitations, and conclusion: this report.
