# Login Attempt Control System (VirtualWorks Task 5)

A Python login attempt control system that mitigates brute-force attacks with salted PBKDF2-HMAC-SHA256 password hashing, constant-time comparisons, temporary account lockouts, enumeration-safe error messages, and append-only audit logging.

## Rules & Security Controls

- **Password storage:** Passwords are never stored in plain text. Each user stores a random 16-byte salt and a PBKDF2-HMAC-SHA256 digest (600,000 iterations), verified with `hmac.compare_digest`.
- **Lockout policy:** `3` consecutive failed attempts lock the account for `5` minutes (`300` seconds) and display the remaining lockout duration.
- **Counter reset:** A successful login resets the failed-attempt counter to `0` and clears any expired lock.
- **Enumeration protection:** Unknown usernames and wrong passwords both return `"Wrong username or password."`, and unknown usernames run a dummy PBKDF2 check to reduce timing differences.
- **Audit logging:** Attempts are appended to `login_attempts.log` in ISO 8601 format (`<timestamp> username=<name|unknown-user> result=<SUCCESS|FAILURE>`). Passwords, salts, and hashes are never logged, and unknown usernames are recorded as `unknown-user` to avoid capturing passwords typed into the username field.

## How to Run

1. Run the interactive CLI:
   ```bash
   python login_system.py