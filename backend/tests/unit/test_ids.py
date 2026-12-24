import re
import time

from app.ids import new_id, short_id

HEX26 = re.compile(r"^[0-9a-f]{26}$")
HEX8 = re.compile(r"^[0-9a-f]{8}$")


def test_new_id_format_and_uniqueness():
    ids = {new_id() for _ in range(2000)}
    assert len(ids) == 2000
    assert all(HEX26.match(i) for i in ids)


def test_new_id_prefix_is_time_ordered_milliseconds():
    first = new_id()
    time.sleep(0.003)
    second = new_id()
    assert first[:12] < second[:12]
    assert abs(int(first[:12], 16) - int(time.time() * 1000)) < 5000


def test_short_id_format_and_uniqueness():
    ids = {short_id() for _ in range(500)}
    assert len(ids) == 500
    assert all(HEX8.match(i) for i in ids)
