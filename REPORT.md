# Secure Coding Review Report

**Application audited:** Student Login System (`vulnerable_app.py`, Python 3)
**Reviewer:** YOUR NAME, Cyber Security Intern at CodeAlpha
**Methods:** Manual code review + static analysis with Bandit 1.9.4
**Scope:** A small practice application written with intentional flaws for learning. Never run it on a real system.

## 1. Summary

The original application contained **7 security vulnerabilities**. Bandit reported **9 findings (3 High, 4 Medium, 2 Low)** and missed one flaw (path traversal), which was found by manual review. After applying fixes in `secure_app.py`, Bandit reports **0 High, 0 Medium and 3 Low** findings, all of which are accepted and explained in section 5.

| Scan | High | Medium | Low | Total |
|---|---|---|---|---|
| Before (`vulnerable_app.py`) | 3 | 4 | 2 | 9 |
| After (`secure_app.py`) | 0 | 0 | 3 | 3 |

## 2. Findings and fixes

| # | Vulnerability | Where (vulnerable_app.py) | Found by | Risk | Fix applied |
|---|---|---|---|---|---|
| 1 | Hardcoded secret (CWE-798) | Line 7 `SECRET_KEY = "admin123"` | Manual + Bandit (B105, Low) | Anyone with the source code knows the secret | Read secrets from environment variables, never from source |
| 2 | Weak password hashing, MD5 (CWE-327) | Lines 15 and 24 | Manual + Bandit (B324, High) | MD5 is fast and unsalted; stolen hashes are cracked quickly | PBKDF2-HMAC-SHA256 with a random salt and 200,000 iterations |
| 3 | SQL Injection (CWE-89) | Line 26 (also line 16) | Manual + Bandit (B608, Medium) | Input `' OR '1'='1' --` logs in without a password; data can be read or deleted | Parameterized queries (`?` placeholders) |
| 4 | OS Command Injection (CWE-78) | Line 35 `os.system("ping -c 1 " + host)` | Manual + Bandit (B605, High) | Input like `x; ls` runs arbitrary commands on the server | Validate input with a regex and call `subprocess.run([...])` without a shell |
| 5 | Code Injection via `eval` (CWE-95) | Line 40 | Manual + Bandit (B307, Medium) | User input is executed as Python code | Parse with `ast` and allow only numbers and basic operators |
| 6 | Insecure deserialization, pickle (CWE-502) | Line 46 | Manual + Bandit (B301, Medium) | A crafted file can run code when loaded | Use JSON, which cannot execute code |
| 7 | Path Traversal (CWE-22) | Line 51 `open("reports/" + filename)` | **Manual only** (not detected by Bandit) | Input `../../secret.txt` reads files outside the reports folder | Resolve the path and check it stays inside the allowed folder |

## 3. Tool results

- `bandit_before.txt`: scan of the vulnerable code
- `bandit_after.txt`: scan of the fixed code
- Screenshots are in the `screenshots/` folder

**Lesson:** static analysis is fast and useful, but it can miss logic flaws such as path traversal. Manual review and static analysis should be used together.

## 4. Secure coding best practices

1. **Never trust user input.** Validate it (allow-lists) and keep data separate from commands.
2. **Use parameterized queries** for every database call.
3. **Never hardcode secrets.** Use environment variables or a secrets manager.
4. **Hash passwords** with a slow, salted algorithm (PBKDF2, bcrypt, Argon2). Never use MD5 or SHA-1.
5. **Avoid dangerous functions:** `eval`, `exec`, `pickle` on untrusted data, `os.system` and `shell=True`.
6. **Restrict file access** and validate file paths.
7. **Apply least privilege** to users, services and file permissions.
8. **Automate checks:** run a static analyzer (Bandit) in every commit or build, and keep dependencies updated.
9. **Peer review** all code before it is released.

## 5. Remaining Low findings (accepted)

The fixed code still shows 3 Low findings, all about `subprocess` (import, call and partial executable path `ping`). They are accepted because the host input is strictly validated with a regex, no shell is used, and a timeout is set. In production, the full path of the executable could be used as an additional hardening step.

## 6. Conclusion

This review showed how small coding mistakes (string concatenation, unsafe functions, weak hashing) lead to serious vulnerabilities, and how simple secure alternatives remove them. Combining manual review with a static analyzer gives the best coverage.
