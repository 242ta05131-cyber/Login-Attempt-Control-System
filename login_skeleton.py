"""Login attempt control (skeleton). Complete the TODOs.
Passwords are stored only as salted PBKDF2 hashes. The clock can be replaced in tests (see test_plan.md).
"""
import hashlib
import hmac
import os
import time
from datetime import datetime
from getpass import getpass

ITERATIONS = 600_000
MAX_ATTEMPTS = 3
LOCK_SECONDS = 5 * 60
SAME_MESSAGE = "Wrong username or password."

now = time.time   # tests can replace this with a fake clock


def hash_password(password, salt=None):
    """Return (salt, hash). A new random salt is made when none is given."""
    salt = salt or os.urandom(16)
    return salt, hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)


def password_matches(password, salt, stored_hash):
    return hmac.compare_digest(hash_password(password, salt)[1], stored_hash)


users = {}     # username -> {"salt": bytes, "hash": bytes, "failed": 0, "locked_until": 0.0}


def add_user(username, password):
    salt, digest = hash_password(password)
    users[username] = {"salt": salt, "hash": digest, "failed": 0, "locked_until": 0.0}


def log_attempt(username, success):
    # TODO: append a line to login_attempts.log: ISO time, username, SUCCESS or FAILURE (see logging_notes.md)
    pass


def login(username, password):
    """Return a message for the user."""
    # TODO 1: unknown username -> return SAME_MESSAGE (and log the failure)
    # TODO 2: if locked (now() < locked_until) -> refuse, and say how many seconds the lock still lasts
    # TODO 3: wrong password -> failed += 1; at MAX_ATTEMPTS set locked_until = now() + LOCK_SECONDS
    # TODO 4: correct password -> failed = 0, log success, welcome the user
    return SAME_MESSAGE


if __name__ == "__main__":
    add_user("demo", "Practice-Only-Pass-1")   # a made-up practice password
    print("Practice user: demo (see test_plan.md). Started", datetime.now().isoformat(timespec="seconds"))
    while True:
        name = input("Username (blank to quit): ").strip()
        if not name:
            break
        print(login(name, getpass("Password: ")))
