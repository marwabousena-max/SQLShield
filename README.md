# SQLShield — SQL Injection Security Testing Lab

SQLShield is a local Docker-based lab that demonstrates SQL injection in a deliberately vulnerable PHP/MySQL application, then compares it with a secured implementation and a ModSecurity Web Application Firewall (WAF).

## Project layout

- `app/vulnerable/` — intentionally vulnerable login and user-search application.
- `app/secure/` — protected implementation using prepared statements, input allow-list validation, session handling, and output escaping.
- `database/init.sql` — creates the `sqlshield.users` table, seeds 50 synthetic accounts (admin + user01–user49), and creates the restricted `secureuser` account.
- `waf/REQUEST-900-CUSTOM-SQLI.conf` — custom ModSecurity rules.
- `tests/` — pytest suite and evidence-generation script.
- `evidence/union_authbypass/` — screenshots and notes for authentication bypass and UNION SQLi.
- `evidence/blind_sqli/` — Boolean/time-based blind SQLi screenshots, sqlmap logs, and extracted output.
- `evidence/waf/` — WAF rule description and sample audit log.
- `evidence/tests/` — two test-run outputs, JUnit XML, before/after summary, and the original test-artifact hash list.
- `docs/` — consolidated CVSS assessment and final project report.
- `evidence/reports/` — SHA-256 integrity manifest and verification script.

## Requirements

- Docker Desktop with Docker Compose.
- Python 3.10+ (Python 3.13.14 was used for the recorded test runs).
- Python packages listed in `tests/requirements.txt`.

## Run the lab

From this directory (the directory containing `docker-compose.yml`):

```bash
docker compose up -d --build
docker compose ps
```

Endpoints are bound to loopback only:

| Component | URL |
|---|---|
| Vulnerable PHP application | http://127.0.0.1:8080 |
| Secure PHP application (direct) | http://127.0.0.1:8083 |
| Secure application through ModSecurity WAF | http://127.0.0.1:8084 |

The database is internal to the Docker network and is not published to a host port.

The test suite uses the seeded demonstration credentials `admin` / `admin123`. These credentials are for this isolated lab only and must never be reused in a real system.

## Run the automated tests

Install dependencies:

```bash
python -m venv .venv
# Windows PowerShell:
.venv\Scripts\Activate.ps1
# Linux/macOS:
# source .venv/bin/activate

python -m pip install -r tests/requirements.txt
```

Run the tests once:

```bash
pytest tests/test_sqlshield.py -v
```

To reproduce the two recorded runs and regenerate the before/after report and original test-artifact hashes:

```bash
python tests/run_evidence.py
```

The script expects all three services to be running. Its recorded results in `evidence/tests/` show 39 tests passed in each of two runs.

## Evidence integrity

A consolidated SHA-256 manifest is stored at:

`evidence/reports/SHA256SUMS.txt`

Verify it from the SQLShield project directory:

```bash
python evidence/reports/verify_hashes.py
```

The manifest covers the source files and the collected evidence artifacts, including screenshots, logs, test outputs, reports, SQL dump, and WAF configuration. If any covered file is edited after the manifest is generated, verification should report a mismatch; regenerate the manifest only after intentionally updating the evidence.

`evidence/tests/SHA256SUMS.txt` is the earlier, narrower manifest produced by the test-evidence script. It is retained as part of the original project evidence.

## Important evidence notes

1. The automated suite has 39 parameterized test executions per run: 6 valid-input executions and 33 attack-test executions across the vulnerable, secure-direct, and secure-plus-WAF targets. The summary groups the attack scenarios as 11 per target.
2. Both recorded runs passed all 39 tests, and the generated report says the outcomes were identical.
3. The current `database/init.sql` seeds 50 accounts. The historical sqlmap dump in `evidence/blind_sqli/` reports 31 rows. Treat that dump as a capture from an earlier/different database snapshot, not as proof that the current 50-row seed was dumped.
4. The project is an intentionally vulnerable, local-only educational lab. Do not expose the vulnerable service or database to the public internet. Use only synthetic data and an isolated environment.
5. CVSS in `docs/CVSS_Assessment.md` is an analyst assessment based on the demonstrated impact and the stated local lab context; it is not a vendor-issued score or an independently validated penetration-test rating.

## Team contribution

This documentation and evidence consolidation correspond to Raghd’s assigned contribution: CVSS scoring, evidence pack integrity (SHA-256), README, and final report.
