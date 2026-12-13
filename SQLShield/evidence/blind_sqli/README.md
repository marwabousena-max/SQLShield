# Blind SQL Injection Evidence — SQLShield

## 1. Overview
This directory documents the discovery, manual verification, and `sqlmap` exploitation of **Blind SQL Injection** (Boolean-based and Time-based) in the SQLShield authentication endpoint (`POST /index.php`, parameter `username`).

- **Target:** `http://192.168.112.1:8080/index.php`
- **Vulnerable Parameter:** `username` (POST)
- **DBMS & Stack:** MySQL (`sqlshield` database), PHP 8.2.36, Apache 2.4.71 on Linux Debian

---

## 2. Manual Exploitation

### Boolean-Based Blind SQL Injection
- **TRUE Condition:**
  ```sql
  admin' AND SUBSTRING(database(),1,1)='s' -- -