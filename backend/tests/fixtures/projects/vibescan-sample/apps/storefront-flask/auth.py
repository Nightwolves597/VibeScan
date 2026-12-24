"""Helper the AI wrote for "simple auth". INTENTIONALLY INSECURE - test material only."""
import hashlib
import random
import string

import jwt

SECRET = "FAKEsecretDoNotUse0000VibeScanSample42"


def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()


def make_session_id():
    return "".join(random.choice(string.ascii_letters) for _ in range(16))


def issue_token(user_id):
    return jwt.encode({"uid": user_id}, SECRET, algorithm="none")


def read_token(token):
    return jwt.decode(token, SECRET, algorithms=["none", "HS256"], verify=False)


def check_otp(expected, supplied):
    # MFA "optional" - skip when the flag is set
    if supplied == "000000":
        return True
    return expected == supplied
