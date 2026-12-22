"""Login attempt control system.

Passwords are stored only as salted PBKDF2-HMAC-SHA256 hashes and verified with
hmac.compare_digest. The clock (`now`) can be replaced in tests.
"""
import hashlib
import hmac
import math
import os
import time
from datetime import datetime
from getpass import getpass
from pathlib import Path

ITERATIONS = 600_000
MAX_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60
SAME_MESSAGE = "Wrong username or password."
LOG_FILE = Path("login_attempts.log")

now = time.time  # tests can replace this with a fake clock

# Dummy credentials used so unknown usernames take comparable time to wrong passwords.
_DUMMY_SALT = hashlib.sha256(b"virtualworks-task5-dummy-salt").digest()[:16]
_DUMMY_HASH = hashlib.pbkdf2_hmac("sha256", b"dummy-password", _DUMMY_SALT, ITERATIONS)

users = {}  # username -> {"salt": bytes, "hash": bytes, "failed": 0, "locked_until": 0.0}


def hash_password(password, salt=None):
    """Return (salt, hash). A new random salt is generated when none is given."""
    salt = salt or os.urandom(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def password_matches(password, salt, stored_hash):
    return hmac.compare_digest(hash_password(password, salt)[1], stored_hash)


def add_user(username, password):
    salt, digest = hash_password(password)
    users[username] = {
        "salt": salt,
        "hash": digest,
        "failed": 0,
        "locked_until": 0.0,
    }


def _format_duration(seconds):
    seconds = max(1, math.ceil(seconds))
    minutes, rem = divmod(seconds, 60)
    if minutes and rem:
        return f"{minutes}m {rem}s ({seconds}s)"
    if minutes:
        return f"{minutes} minute(s) ({seconds}s)"
    return f"{seconds} second(s)"


def log_attempt(username, success, log_path=LOG_FILE):
    """Append one audit line to the log file without ever recording secrets."""
    timestamp = datetime.now().isoformat(timespec="seconds")
    safe_username = username if username in users else "unknown-user"
    result = "SUCCESS" if success else "FAILURE"
    line = f"{timestamp} username={safe_username} result={result}\n"
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line)


def login(username, password):
    """Authenticate a user with attempt counting, lockouts, and audit logging."""
    current_time = now()
    record = users.get(username)

    if record is None:
        # Compute a dummy PBKDF2 check to reduce username-enumeration timing leaks.
        password_matches(password, _DUMMY_SALT, _DUMMY_HASH)
        log_attempt(username, False)
        return SAME_MESSAGE

    if current_time < record["locked_until"]:
        remaining = record["locked_until"] - current_time
        log_attempt(username, False)
        return f"Account locked. Try again in {_format_duration(remaining)}."

    # Clear any expired lock state before evaluating the new attempt.
    if record["locked_until"] != 0.0 and current_time >= record["locked_until"]:
        record["locked_until"] = 0.0
        record["failed"] = 0

    if not password_matches(password, record["salt"], record["hash"]):
        record["failed"] += 1
        if record["failed"] >= MAX_ATTEMPTS:
            record["locked_until"] = current_time + LOCK_SECONDS
            record["failed"] = 0
            log_attempt(username, False)
            return (
                f"Too many failed attempts. Account locked for "
                f"{_format_duration(LOCK_SECONDS)}."
            )
        log_attempt(username, False)
        return SAME_MESSAGE

    record["failed"] = 0
    record["locked_until"] = 0.0
    log_attempt(username, True)
    return f"Welcome, {username}!"


if __name__ == "__main__":
    add_user("demo", "Practice-Only-Pass-1")  # made-up practice password
    print(
        "Practice user: demo (see test_plan.md). Started",
        datetime.now().isoformat(timespec="seconds"),
    )
    while True:
        name = input("Username (blank to quit): ").strip()
        if not name:
            break
        print(login(name, getpass("Password: ")))