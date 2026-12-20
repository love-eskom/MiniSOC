# Detection Engine

**Date:** 15 December 2026  
**Author:** GK Thabethe  
**GitHub:** [love-eskom](https://github.com/love-eskom)

---

### About

detection_engine.py acts as a traffic controller for MiniSOC. It connects short term memory (stateCache) with security rules (BruteForce) and it also filters duplicate alerts.


1. The Rule Contract 
```python 

class DetectionRule(Protocol)

```

A standard that any plugged in rule must satisty.

- A **rule_id** (like "RULE-101")

- An evaluate(events) method that takes a list of events and then returns either an **Alert** or **None**.

2. The Ochestrator
```python
class DetectionEngine
```

This is the main coordinating class. 

- **self.state_cache** : The short-term memory that holds recent events inside a sliding window (e.g the last 5 minutes)

- **self.rules** : A list of detection rules to run against incoming activity.

- **self._suppressed** : A python set storing **_(rule_id, source_ip)_** pairs (e.g    "RULE-101", "192.168.101.1"). 

3. 

```python
process_event(self, event)
```

Everytime a log line is parsed into a clean **EventSchema** it gets passed into **process_event**. 

- Events without IPs are skipped (**if event.source_ip is None**). If a log has no source IP, we cannot group it by attacker or track in StateCache, so we stop and return an empty list [].

- Save to memory **self.state_cache.add(event)**. The new event is added to StateCache under its source_ip. 
