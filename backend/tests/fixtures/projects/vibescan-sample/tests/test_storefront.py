"""Smoke tests for the storefront. Test material: asserts are fine here, the secrets are FAKE."""
import requests

BASE = "http://127.0.0.1:5000"


def login(username, password):
    return requests.post(BASE + "/login", data={"username": username, "password": password})


def test_login_works():
    resp = login("admin", password="admin123")
    assert resp.status_code == 200


def test_search_escapes_input():
    resp = requests.get(BASE + "/search", params={"q": "<script>"})
    assert "<script>" not in resp.text
