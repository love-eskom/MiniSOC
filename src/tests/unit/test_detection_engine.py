from datetime import datetime, timedelta

import pytest

from minisoc.detection.detection_engine import DetectionEngine
from minisoc.detection.rules.brute_force import BruteForce
from minisoc.detection.state_cache import StateCache
from minisoc.models.alert import Alert
from minisoc.models.event import EventSchema


def make_event(
    source_ip: str | None = "185.220.101.42",
    timestamp: datetime | None = None,
    event_type: str = "SSH authentication",
    status: str = "Failed",
    user: str = "root",
) -> EventSchema:
    """Helper to build normalized EventSchema instances for tests."""
    return EventSchema(
        timestamp=timestamp or datetime(2026, 12, 14, 12, 0, 0),
        source_ip=source_ip,
        event_type=event_type,
        status=status,
        user=user,
    )


@pytest.fixture
def engine() -> DetectionEngine:
    """Provides a fresh DetectionEngine with a 300s StateCache and RULE-101."""
    cache = StateCache(window_seconds=300)
    rule = BruteForce(login_threshold=5, window_seconds=300)
    return DetectionEngine(state_cache=cache, rules=[rule])


def test_triggers_alert_at_threshold(engine: DetectionEngine) -> None:
    """Fires a single RULE-101 alert when an IP reaches the failure threshold."""
    base_time = datetime(2026, 12, 14, 12, 0, 0)

    # First 4 failed attempts should not trigger an alert
    for i in range(4):
        alerts = engine.process_event(
            make_event(timestamp=base_time + timedelta(seconds=i * 10))
        )
        assert alerts == []

    # 5th failed attempt hits the threshold and triggers 1 alert
    alerts = engine.process_event(
        make_event(timestamp=base_time + timedelta(seconds=40))
    )

    assert len(alerts) == 1
    assert isinstance(alerts[0], Alert)
    assert alerts[0].rule_id == "RULE-101"
    assert alerts[0].source_ip == "185.220.101.42"


def test_suppresses_duplicate_alerts_above_threshold(engine: DetectionEngine) -> None:
    """Does not spam duplicate alerts on 6th+ failed attempts inside the window."""
    base_time = datetime(2026, 12, 14, 12, 0, 0)

    # Reach threshold on attempt 5
    for i in range(5):
        engine.process_event(
            make_event(timestamp=base_time + timedelta(seconds=i * 5))
        )

    # Attempts 6 and 7 remain suppressed while the active count stays >= 5
    alerts_6 = engine.process_event(
        make_event(timestamp=base_time + timedelta(seconds=25))
    )
    alerts_7 = engine.process_event(
        make_event(timestamp=base_time + timedelta(seconds=30))
    )

    assert alerts_6 == []
    assert alerts_7 == []


def test_rearms_suppression_after_events_expire(engine: DetectionEngine) -> None:
    """Re-arms alerting once old events age out and a new burst hits threshold."""
    base_time = datetime(2026, 12, 14, 12, 0, 0)

    # First burst: 5 attempts at t = 0..40s -> triggers alert
    for i in range(5):
        engine.process_event(
            make_event(timestamp=base_time + timedelta(seconds=i * 10))
        )

    # Second burst starts 400s later (all prior events > 300s window expire)
    later = base_time + timedelta(seconds=400)
    for i in range(4):
        alerts = engine.process_event(
            make_event(timestamp=later + timedelta(seconds=i * 5))
        )
        assert alerts == []

    # 5th event in the new window re-triggers the alert
    retriggered = engine.process_event(
        make_event(timestamp=later + timedelta(seconds=20))
    )
    assert len(retriggered) == 1
    assert retriggered[0].rule_id == "RULE-101"


def test_tracks_multiple_source_ips_independently(engine: DetectionEngine) -> None:
    """Events from different IPs are evaluated and suppressed independently."""
    base_time = datetime(2026, 12, 14, 12, 0, 0)

    # 3 failures from IP A, 3 failures from IP B -> neither reaches 5
    for i in range(3):
        assert (
            engine.process_event(
                make_event(
                    source_ip="185.220.101.42",
                    timestamp=base_time + timedelta(seconds=i),
                )
            )
            == []
        )
        assert (
            engine.process_event(
                make_event(
                    source_ip="192.168.1.50",
                    timestamp=base_time + timedelta(seconds=i),
                )
            )
            == []
        )


def test_ignores_event_without_source_ip(engine: DetectionEngine) -> None:
    """Events with source_ip=None return no alerts and do not raise errors."""
    alerts = engine.process_event(make_event(source_ip=None))
    assert alerts == []


def test_successful_logins_do_not_trigger_alert(engine: DetectionEngine) -> None:
    """Non-failed events are cached without triggering false-positive alerts."""
    base_time = datetime(2026, 12, 14, 12, 0, 0)

    for i in range(6):
        alerts = engine.process_event(
            make_event(
                status="Success",
                timestamp=base_time + timedelta(seconds=i * 5),
            )
        )
        assert alerts == []