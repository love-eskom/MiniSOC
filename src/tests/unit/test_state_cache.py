import pytest 
from datetime import datetime
from minisoc.detection.state_cache import StateCache
from minisoc.models.event import EventSchema



def make_event(
    source_ip: str | None = "192.168.1.50",
    timestamp: datetime | None = None,
) -> EventSchema: return EventSchema(
    timestamp=timestamp or datetime(2026, 11, 23, 10, 0, 0),
    source_ip=source_ip,
    user="admin",
    event_type="ssh_failed_login",
)

def test_add_and_get_groups_by_source_ip():
    cache = StateCache()
    cache.add_event(make_event(source_ip="192.168.1.50"))
    cache.add_event(make_event(source_ip="192.168.1.50"))
    cache.add_event(make_event(source_ip="10.0.0.1"))
    
    assert len(cache.get_events("192.168.1.50")) == 2
    assert len(cache.get_events("10.0.0.1")) == 1
    
def test_add_event_ignores_none_source_ip():
    cache = StateCache()
    cache.add_event(make_event(source_ip=None))

    assert cache.events == {}

def test_get_events_unknown_ip_returns_empty_list():
    cache = StateCache()
    cache.add_event(make_event(source_ip="192.168.8.1"))

    assert cache.get_events("10.0.0.1") == []
    
def test_expire_events_respects_inclusive_boundary():
    cache = StateCache(window_seconds=300)
    ip = "192.168.1.50"

    expired_event = make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 0, 59))
    boundary_event = make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 1, 0))
    recent_event = make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 3, 0))

    cache.add_event(expired_event)
    cache.add_event(boundary_event)
    cache.add_event(recent_event)

    cache.expire_events(ip, current_time=datetime(2026, 11, 23, 10, 6, 0))

    remaining = cache.get_events(ip)
    assert len(remaining) == 2
    assert remaining[0].timestamp == datetime(2026, 11, 23, 10, 1, 0)
    assert remaining[1].timestamp == datetime(2026, 11, 23, 10, 3, 0)

def test_expire_events_deletes_key_when_all_events_expire():
    cache = StateCache(window_seconds=300)
    ip = "192.168.1.50"

    cache.add_event(make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 0, 0)))
    cache.expire_events(ip, current_time=datetime(2026, 11, 23, 10, 6, 0))

    assert ip not in cache.events
    assert cache.get_events(ip) == []
    
def test_invalid_window_seconds_rejected() -> None:
    with pytest.raises(ValueError):
        StateCache(window_seconds=0)

    with pytest.raises(ValueError):
        StateCache(window_seconds=-300)

    with pytest.raises(TypeError):
        StateCache(window_seconds=True)
        
def test_get_events_returns_copy_to_protect_internal_state() -> None:
    cache = StateCache()
    ip = "192.168.1.50"
    cache.add_event(make_event(source_ip=ip))

    returned_events = cache.get_events(ip)
    returned_events.clear()

    assert len(cache.get_events(ip)) == 1
    

def test_expire_events_handles_out_of_order_timestamps() -> None:
    cache = StateCache(window_seconds=300)
    ip = "192.168.1.50"

    recent_event = make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 4, 0))
    expired_event = make_event(source_ip=ip, timestamp=datetime(2026, 11, 23, 10, 0, 30))

    # Add newer event before older event
    cache.add_event(recent_event)
    cache.add_event(expired_event)

    cache.expire_events(ip, current_time=datetime(2026, 11, 23, 10, 6, 0))

    remaining = cache.get_events(ip)
    assert len(remaining) == 1
    assert remaining[0].timestamp == datetime(2026, 11, 23, 10, 4, 0)
    
    
def test_expire_events_unknown_ip_does_not_raise() -> None:
    cache = StateCache()
    cache.expire_events("10.0.0.99", current_time=datetime(2026, 11, 23, 10, 6, 0))
    assert cache.events == {}
    