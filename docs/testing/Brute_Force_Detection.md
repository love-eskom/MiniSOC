# RULE-101: Brute Force Detection

**Date:** 10 December 2026  
**Author:** GK Thabethe  
**GitHub:** [love-eskom](https://github.com/love-eskom)

---

## Case 1: Multiple Different Source IPs Return None

### Original code from `brute_force.py`

```python
failed_events: list[EventSchema] = []

for event in events:
    if event.event_type == "SSH authentication" and event.status == "Failed":
        failed_events.append(event)

if len(failed_events) < self.login_threshold:
    return None

first_seen = failed_events[0].timestamp
last_seen = failed_events[0].timestamp
```

### The test

```python
def test_multiple_different_source_ip() -> None:
    rule = BruteForce(login_threshold=5)

    events = [
        make_event(),
        make_event(),
        make_event(),
        make_event(source_ip="192.168.1.50"),
        make_event(source_ip="192.168.1.50"),
    ]

    alert = rule.evaluate(events)

    assert alert is None
```

### Explanation

This test exposed a flaw in the previous implementation: failed authentication events from different source IPs were being combined into one list.

The test creates three failed attempts from the default IP (`185.220.101.42`) and two from `192.168.1.50`.

The previous implementation behaved as follows:

1. `failed_events` collected all five qualifying events, regardless of their source IP.
2. `len(failed_events) < self.login_threshold` evaluated to `False` because `5 < 5` is false.
3. The code then used `failed_events[0].source_ip` as the source IP for the alert.
4. **Result:** A false positive. Neither IP individually reached the threshold of five attempts.

### Target behaviour: Group events by source IP

Each source IP must be evaluated independently.

Expected grouping:

```text
185.220.101.42 : [e1, e2, e3]
192.168.1.50   : [e4, e5]
```

Neither IP has reached the threshold, so the rule should return `None`.

### Updated code

```python
events_by_ip: dict[str, list[EventSchema]] = {}

for event in events:
    if (
        event.event_type == "SSH authentication"
        and event.status == "Failed"
        and event.source_ip is not None
    ):
        events_by_ip.setdefault(event.source_ip, []).append(event)

for source_ip, ip_events in events_by_ip.items():
    if len(ip_events) < self.login_threshold:
        continue

    first_seen = ip_events[0].timestamp
    last_seen = ip_events[0].timestamp
```

The events are now grouped by source IP. Each group is checked against the threshold independently.

---

### Python concepts worth understanding

- **Dictionary of lists:** `events_by_ip` maps each source IP to its own list of events. This prevents events from different IPs being counted together.
- **`setdefault()`:** Creates an empty list for an IP if it doesn't already exist, then returns that list so the event can be appended.
- **`dict[str, list[EventSchema]]`:** A type annotation describing a dictionary with string keys and lists of `EventSchema` objects as values.
- **`continue`:** Skips the current IP when it hasn't reached the threshold and moves on to the next IP.
- **`source_ip is not None`:** Excludes events without a source IP because they cannot be reliably attributed to an individual source.

**Design decision:** Grouping by source IP ensures that the detection rule identifies repeated attempts from one source rather than treating unrelated authentication failures as a single brute-force attack.
