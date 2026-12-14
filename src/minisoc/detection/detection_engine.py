from typing import Protocol

from minisoc.detection.state_cache import StateCache
from minisoc.models.alert import Alert
from minisoc.models.event import EventSchema


class DetectionRule(Protocol):
    """Contract that all detection rules must satisfy."""

    rule_id: str

    def evaluate(self, events: list[EventSchema]) -> Alert | None:
        ...


class DetectionEngine:
    """Manages event caching, rule evaluation, and alert deduplication."""

    def __init__(self, state_cache: StateCache, rules: list[DetectionRule]) -> None:
        self.state_cache = state_cache
        self.rules = rules
        self._suppressed: set[tuple[str, str]] = set()

    def process_event(self, event: EventSchema) -> list[Alert]:
        """Process a single normalized event and return any triggered alerts."""
        if event.source_ip is None:
            return []

        self.state_cache.add_event(event)
        self.state_cache.expire_events(event.source_ip, event.timestamp)

        active_events = self.state_cache.get_events(event.source_ip)
        triggered_alerts: list[Alert] = []

        for rule in self.rules:
            suppression_key = (rule.rule_id, event.source_ip)
            alert = rule.evaluate(active_events)

            if alert is None:
                self._suppressed.discard(suppression_key)
            elif suppression_key not in self._suppressed:
                self._suppressed.add(suppression_key)
                triggered_alerts.append(alert)

        return triggered_alerts