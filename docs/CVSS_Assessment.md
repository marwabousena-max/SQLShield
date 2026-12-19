# SQLShield — CVSS v3.1 Assessment

## Finding

**CWE-89: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')**

The vulnerable application concatenates untrusted login and search values directly into SQL statements. The supplied evidence demonstrates authentication bypass, error disclosure, UNION-based extraction of database information and user credentials, and Boolean/time-based blind injection.

## Proposed base score

**8.2 / 10.0 — High**

**CVSS v3.1 vector:** `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`

This is an assessment of the vulnerable application behavior demonstrated in the lab. It assumes the vulnerable HTTP endpoint is reachable by an attacker over a network. The actual Compose configuration binds the host ports to `127.0.0.1`, so the supplied deployment is loopback-only; the score should not be interpreted as a statement that this particular host deployment is internet-accessible.

## Metric rationale

| Metric | Value | Rationale |
|---|---|---|
| Attack Vector (AV) | Network (N) | The flaw is triggered by crafted HTTP POST parameters. |
| Attack Complexity (AC) | Low (L) | The recorded payloads require no special conditions beyond sending crafted requests. |
| Privileges Required (PR) | None (N) | Login injection is demonstrated before authentication. |
| User Interaction (UI) | None (N) | No other user's action is needed. |
| Scope (S) | Unchanged (U) | The affected application and its backing database are treated as operating within the same security authority for this assessment. |
| Confidentiality (C) | High (H) | UNION/sqlmap evidence shows extraction of database metadata and user records, including plaintext passwords in the vulnerable dataset. |
| Integrity (I) | Low (L) | Authentication bypass is demonstrated, but the supplied evidence does not demonstrate unauthorized modification of stored database records. |
| Availability (A) | None (N) | No sustained service outage or destructive availability impact is demonstrated. |

## Impact and supporting evidence

- Authentication bypass is documented in `evidence/union_authbypass/README.md` and its screenshots.
- UNION extraction of database/version information and user credentials is documented in the same evidence folder.
- Boolean-based and time-based blind injection are documented in `evidence/blind_sqli/`, including sqlmap logs and screenshots.
- The automated tests exercise the vulnerable behavior and verify that the secure and WAF-protected variants reject the same attack classes.

The score deliberately does not assign High integrity or availability impact because the supplied evidence does not show successful data modification or service disruption. If the team later demonstrates those impacts, reassess the vector rather than silently changing this score.

## CVSS limitations

- This score applies to the intentionally vulnerable version, not the secure implementation.
- The score assumes network reachability of the endpoint. The included Docker Compose file binds ports to localhost; exposure beyond the host would change the deployment context and should be assessed separately.
- CVSS is a severity rating, not a probability of exploitation or a measurement of residual risk after controls.
- The WAF is defense-in-depth. It does not replace parameterized queries, validation, secure credential storage, and least-privilege database permissions.
