"""Administrator accounts: PBKDF2 password hashes and brute-force lockout."""
import hashlib
import hmac
import os
import re
import sqlite3

import db

ITERATIONS = 200_000
MIN_PASSWORD_LENGTH = 10
MAX_FAILURES = 5
LOCKOUT_SECONDS = 300
_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")
_DUMMY_SALT = b"\x00" * 16


def _hash(password, salt, iterations=ITERATIONS):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def check_password_strength(password):
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters."
    if password.lower() == password or not any(ch.isdigit() for ch in password):
        return "Password must mix upper/lower case letters and include a digit."
    return ""


def create_user(username, password):
    username = (username or "").strip()
    if not _USERNAME_RE.match(username):
        return False, "Username must be 3-32 characters (letters, digits, . _ -)."
    problem = check_password_strength(password or "")
    if problem:
        return False, problem
    salt = os.urandom(16)
    try:
        db.insert_user(username, salt, _hash(password, salt), ITERATIONS)
    except sqlite3.IntegrityError:
        return False, "That username already exists."
    return True, "Account created."


def authenticate(username, password):
    username = (username or "").strip()
    if db.recent_failed_logins(username, LOCKOUT_SECONDS) >= MAX_FAILURES:
        return False, f"Too many failed attempts. Try again in {LOCKOUT_SECONDS // 60} minutes."

    user = db.get_user(username)
    if user:
        candidate = _hash(password or "", user["salt"], user["iterations"])
        valid = hmac.compare_digest(candidate, user["pw_hash"])
    else:
        _hash(password or "", _DUMMY_SALT)      # keep timing similar for unknown users
        valid = False

    if not valid:
        db.record_failed_login(username)
        return False, "Invalid username or password."
    db.clear_failed_logins(username)
    return True, ""


def change_password(username, old_password, new_password):
    user = db.get_user(username)
    if not user or not hmac.compare_digest(
            _hash(old_password or "", user["salt"], user["iterations"]), user["pw_hash"]):
        return False, "Current password is incorrect."
    problem = check_password_strength(new_password or "")
    if problem:
        return False, problem
    salt = os.urandom(16)
    db.update_password(username, salt, _hash(new_password, salt), ITERATIONS)
    return True, "Password changed."
