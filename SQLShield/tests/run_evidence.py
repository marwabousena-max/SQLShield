"""SQLShield Step 4: run the pytest suite twice, compare runs, write before/after
report and SHA-256 hashes into evidence/tests/.  Run from the SQLShield folder:
    .venv\\Scripts\\python tests\\run_evidence.py
"""
import hashlib
import os
import platform
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
OUT = BASE / "evidence" / "tests"
OUT.mkdir(parents=True, exist_ok=True)
VALID_PREFIXES = ("test_tc01", "test_tc02")


def now() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z")


def run_pytest(n: int) -> dict:
    xml_path = OUT / f"run{n}.xml"
    started = now()
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "tests/test_sqlshield.py", "-v",
         "-p", "no:cacheprovider", f"--junitxml={xml_path}"],
        cwd=BASE, capture_output=True, text=True, encoding="utf-8",
        errors="replace", env=env,
    )
    header = f"# SQLShield pytest run {n} | started {started} | finished {now()} | exit code {proc.returncode}\n"
    (OUT / f"run{n}_output.txt").write_text(header + proc.stdout + proc.stderr, encoding="utf-8")
    results = {}
    for tc in ET.parse(xml_path).getroot().iter("testcase"):
        bad = tc.find("failure") is not None or tc.find("error") is not None
        skipped = tc.find("skipped") is not None
        results[tc.get("name")] = "SKIPPED" if skipped else ("FAILED" if bad else "PASSED")
    print(f"run{n}: {sum(v == 'PASSED' for v in results.values())}/{len(results)} passed")
    return results


def target_of(name: str) -> str:
    if "secure_direct" in name:
        return "secure (direct)"
    if "waf" in name:
        return "secure + WAF"
    return "vulnerable"


def summarise(results: dict) -> dict:
    s = {}
    for name, outcome in results.items():
        t = target_of(name)
        d = s.setdefault(t, {"attacks": 0, "attack_ok": 0, "valid": 0, "valid_ok": 0})
        ok = outcome == "PASSED"
        if name.startswith(VALID_PREFIXES):
            d["valid"] += 1
            d["valid_ok"] += ok
        else:
            d["attacks"] += 1
            d["attack_ok"] += ok  # PASSED = expected behaviour happened
    return s


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> int:
    r1, r2 = run_pytest(1), run_pytest(2)
    identical = r1 == r2 and len(r1) > 0
    s1 = summarise(r1)
    lines = [
        "# SQLShield - Before vs After Test Report (O5)", "",
        f"Generated: {now()}  ",
        f"Environment: Python {platform.python_version()} on {platform.system()}  ",
        f"Total tests: {len(r1)} | Run 1 passed: {sum(v == 'PASSED' for v in r1.values())} | "
        f"Run 2 passed: {sum(v == 'PASSED' for v in r2.values())}  ",
        f"**Run 1 vs Run 2 identical: {'YES' if identical else 'NO'}**", "",
        "## Before (vulnerable) vs After (secure)", "",
        "| Target | Attack tests | Attacks that SUCCEEDED / leaked | Attack success rate | Attacks blocked | Valid inputs OK |",
        "|---|---|---|---|---|---|",
    ]
    for t in ("vulnerable", "secure (direct)", "secure + WAF"):
        d = s1.get(t, {"attacks": 0, "attack_ok": 0, "valid": 0, "valid_ok": 0})
        if t == "vulnerable":  # a PASSED attack test means the exploit worked
            succ, blocked = d["attack_ok"], d["attacks"] - d["attack_ok"]
        else:                  # a PASSED attack test means the attack was stopped
            succ, blocked = d["attacks"] - d["attack_ok"], d["attack_ok"]
        rate = f"{100 * succ / d['attacks']:.0f}%" if d["attacks"] else "n/a"
        lines.append(f"| {t} | {d['attacks']} | {succ} | {rate} | {blocked} | {d['valid_ok']}/{d['valid']} |")
    lines += ["", "Expected: vulnerable = 100%, secure (direct) = 0%, secure + WAF = 0%, all valid inputs OK.", "",
              "## Per-test results", "", "| Test | Run 1 | Run 2 |", "|---|---|---|"]
    for name in sorted(set(r1) | set(r2)):
        lines.append(f"| `{name}` | {r1.get(name, '-')} | {r2.get(name, '-')} |")
    report = OUT / "before_after_report.md"
    report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    files = [BASE / "tests/test_sqlshield.py", BASE / "tests/requirements.txt", BASE / "tests/run_evidence.py",
             BASE / "waf/REQUEST-900-CUSTOM-SQLI.conf", BASE / "evidence/waf/README.md",
             BASE / "evidence/waf/waf_audit_sample.log", OUT / "run1_output.txt", OUT / "run2_output.txt",
             OUT / "run1.xml", OUT / "run2.xml", report]
    sums = [f"{sha256(f)}  {f.relative_to(BASE).as_posix()}" for f in files if f.exists()]
    (OUT / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
    print("\n".join(lines[6:16]))
    print(f"Identical runs: {identical} | hashes written to evidence/tests/SHA256SUMS.txt")
    return 0 if identical and all(v == "PASSED" for v in r1.values()) else 1


if __name__ == "__main__":
    sys.exit(main())