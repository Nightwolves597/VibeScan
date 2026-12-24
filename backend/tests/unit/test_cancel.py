import threading

from app.jobs.cancel import SHUTDOWN, CancelToken


def test_token_starts_clear_and_sets_once():
    token = CancelToken()
    assert token.is_set() is False
    token.set()
    assert token.is_set() is True
    token.set()  # idempotent
    assert token.is_set() is True


def test_wait_returns_false_on_timeout_and_true_when_set():
    token = CancelToken()
    assert token.wait(0.05) is False
    threading.Timer(0.05, token.set).start()
    assert token.wait(2.0) is True


def test_set_from_another_thread_is_visible():
    token = CancelToken()
    t = threading.Thread(target=token.set)
    t.start()
    t.join()
    assert token.is_set() is True


def test_reason_is_recorded_and_the_first_one_wins():
    token = CancelToken()
    assert token.reason is None
    token.set(SHUTDOWN)
    token.set()  # a later plain cancel does not overwrite it
    assert token.is_set() and token.reason == SHUTDOWN
    user = CancelToken()
    user.set()
    user.set(SHUTDOWN)
    assert user.reason is None
