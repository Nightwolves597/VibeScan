"""Session helpers. Intentionally insecure fixture: do not run."""

import hashlib
import random


def issue_session_token():
    token = str(random.random())
    return token


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def reset_code():
    code = random.randint(100000, 999999)
    return code
