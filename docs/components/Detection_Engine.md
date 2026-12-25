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

3. Proccessing incoming events

```python
process_event(self, event)
```

Everytime a log line is parsed into a clean **EventSchema** it gets passed into **process_event**. 

- Events without IPs are skipped (**if event.source_ip is None**). If a log has no source IP, we cannot group it by attacker or track in StateCache, so we stop and return an empty list [].

- Save to memory **self.state_cache.add(event)**. The new event is added to StateCache under its source_ip. 

-  Clean up old histroy  **self.state_cache.expire_event(event)** : Using the incoming event timestamp (not the users live clock) StateCache throws away events older than the time window. 

- Pull recent activity **active_events = self.state_cache.get_events(...)**. The engine engine grabs only the active events for that specific **source_ip**

- Rule evaluation: The engine loops through every rule in **self.rules** and passes **active_events** to each one
   
    it calls **alert = rule.evaluate(active_events)**.
    Each rule checks events using its own logic (e.g RULE-101) checks for 5 failed SSH logins.
    The engine does not need to know how any rule works it only checks whhat comes back

- Alert suppression. To stop repeated alerts during the same ongoinig attack, the engine tracks **(rule_id, source_ip)** pairs inside **self._suppressed** 

    Putting both values together in a touple means two different IPs can trigger the same rule separatley, and one IP can trigger different rules separetley.

    **if alert is None**, the engine calls **self._suppressed.discard(suppression_key)**. That clears the key so that a brand new attack later can trigger a fresh alert.

    if **alert** is returned and the key is not in **self._suppressed** the engine adds the key to the set and saves the alert, if the key is already in **self._suppressed** the repeat alert is ignored. 

    return value 


- **process_event()** Returns a list **list[Alert]** instead of a single Alert because one event can trigger more than one rule at the same time. 

    if no rules are triggered or suppressed: returns []
    one rule triggered: retuns [alert]
    multiple rules triggered: returns [alert_1, alert_2,..]