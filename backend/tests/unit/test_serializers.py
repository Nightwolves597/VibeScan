import pytest

from app.api import serializers
from tests.unit.test_schemas import FINDING_AI, SCAN_AI


def test_ai_loaders_default_to_empty_and_can_be_set_and_reset():
    assert serializers.finding_ai_for(None, [1, 2]) == {}
    assert serializers.scan_ai_for(None, ["s1"]) == {}
    serializers.set_ai_loaders(findings=lambda s, ids: {i: FINDING_AI for i in ids})
    assert serializers.finding_ai_for(None, [1]) == {1: FINDING_AI}
    assert serializers.scan_ai_for(None, ["s1"]) == {}  # None keeps the current scans loader
    serializers.set_ai_loaders(scans=lambda s, ids: {i: SCAN_AI for i in ids})
    assert serializers.finding_ai_for(None, [1]) == {1: FINDING_AI}
    assert serializers.scan_ai_for(None, ["s1"]) == {"s1": SCAN_AI}
    serializers.reset_ai_loaders()
    assert serializers.finding_ai_for(None, [1]) == {}


def test_an_empty_page_never_calls_the_loader():
    serializers.set_ai_loaders(findings=lambda s, ids: pytest.fail("called"))
    assert serializers.finding_ai_for(None, []) == {}
