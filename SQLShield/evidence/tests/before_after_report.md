# SQLShield - Before vs After Test Report (O5)

Generated: 2026-12-17 22:30:04 +0200  
Environment: Python 3.13.14 on Windows  
Total tests: 39 | Run 1 passed: 39 | Run 2 passed: 39  
**Run 1 vs Run 2 identical: YES**

## Before (vulnerable) vs After (secure)

| Target | Attack tests | Attacks that SUCCEEDED / leaked | Attack success rate | Attacks blocked | Valid inputs OK |
|---|---|---|---|---|---|
| vulnerable | 11 | 11 | 100% | 0 | 2/2 |
| secure (direct) | 11 | 0 | 0% | 11 | 2/2 |
| secure + WAF | 11 | 0 | 0% | 11 | 2/2 |

Expected: vulnerable = 100%, secure (direct) = 0%, secure + WAF = 0%, all valid inputs OK.

## Per-test results

| Test | Run 1 | Run 2 |
|---|---|---|
| `test_auth_bypass_secure_direct_blocked[TC03_auth_bypass_hash_comment]` | PASSED | PASSED |
| `test_auth_bypass_secure_direct_blocked[TC04_auth_bypass_dash_comment]` | PASSED | PASSED |
| `test_auth_bypass_secure_direct_blocked[TC05_auth_bypass_or_tautology]` | PASSED | PASSED |
| `test_auth_bypass_vulnerable_succeeds[TC03_auth_bypass_hash_comment]` | PASSED | PASSED |
| `test_auth_bypass_vulnerable_succeeds[TC04_auth_bypass_dash_comment]` | PASSED | PASSED |
| `test_auth_bypass_vulnerable_succeeds[TC05_auth_bypass_or_tautology]` | PASSED | PASSED |
| `test_auth_bypass_waf_blocked[TC03_auth_bypass_hash_comment]` | PASSED | PASSED |
| `test_auth_bypass_waf_blocked[TC04_auth_bypass_dash_comment]` | PASSED | PASSED |
| `test_auth_bypass_waf_blocked[TC05_auth_bypass_or_tautology]` | PASSED | PASSED |
| `test_tc01_valid_login[secure_direct-http://127.0.0.1:8083/]` | PASSED | PASSED |
| `test_tc01_valid_login[secure_waf-http://127.0.0.1:8084/]` | PASSED | PASSED |
| `test_tc01_valid_login[vulnerable-http://127.0.0.1:8080/]` | PASSED | PASSED |
| `test_tc02_valid_search[secure_direct-http://127.0.0.1:8083/]` | PASSED | PASSED |
| `test_tc02_valid_search[secure_waf-http://127.0.0.1:8084/]` | PASSED | PASSED |
| `test_tc02_valid_search[vulnerable-http://127.0.0.1:8080/]` | PASSED | PASSED |
| `test_tc06_error_based_probe_secure_direct_blocked` | PASSED | PASSED |
| `test_tc06_error_based_probe_vulnerable_leaks` | PASSED | PASSED |
| `test_tc06_error_based_probe_waf_blocked` | PASSED | PASSED |
| `test_tc10_blind_boolean_true_secure_direct_blocked` | PASSED | PASSED |
| `test_tc10_blind_boolean_true_vulnerable_succeeds` | PASSED | PASSED |
| `test_tc10_blind_boolean_true_waf_blocked` | PASSED | PASSED |
| `test_tc11_blind_boolean_oracle_secure_direct_blocked` | PASSED | PASSED |
| `test_tc11_blind_boolean_oracle_vulnerable_leaks` | PASSED | PASSED |
| `test_tc11_blind_boolean_oracle_waf_blocked` | PASSED | PASSED |
| `test_tc12_blind_time_based_secure_direct_no_delay` | PASSED | PASSED |
| `test_tc12_blind_time_based_vulnerable_delays` | PASSED | PASSED |
| `test_tc12_blind_time_based_waf_blocked_no_delay` | PASSED | PASSED |
| `test_tc13_password_field_sqli_secure_direct_blocked` | PASSED | PASSED |
| `test_tc13_password_field_sqli_vulnerable_succeeds` | PASSED | PASSED |
| `test_tc13_password_field_sqli_waf_blocked` | PASSED | PASSED |
| `test_union_sqli_secure_direct_blocked[TC07_union_extract_db_and_version]` | PASSED | PASSED |
| `test_union_sqli_secure_direct_blocked[TC08_union_dump_plaintext_passwords]` | PASSED | PASSED |
| `test_union_sqli_secure_direct_blocked[TC09_union_extract_schema_tables]` | PASSED | PASSED |
| `test_union_sqli_vulnerable_leaks[TC07_union_extract_db_and_version]` | PASSED | PASSED |
| `test_union_sqli_vulnerable_leaks[TC08_union_dump_plaintext_passwords]` | PASSED | PASSED |
| `test_union_sqli_vulnerable_leaks[TC09_union_extract_schema_tables]` | PASSED | PASSED |
| `test_union_sqli_waf_blocked[TC07_union_extract_db_and_version]` | PASSED | PASSED |
| `test_union_sqli_waf_blocked[TC08_union_dump_plaintext_passwords]` | PASSED | PASSED |
| `test_union_sqli_waf_blocked[TC09_union_extract_schema_tables]` | PASSED | PASSED |
