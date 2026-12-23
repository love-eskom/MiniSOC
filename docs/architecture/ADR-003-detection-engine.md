# ADR-003: Detection Rule Interface and Engine Decoupling

**Status:** Accepted  
**Date:** 15 December 2026  
**Author:** GK Thabethe

## Context

As MiniSOC expands to support multiple detection rules, the DetectionEngine needs a consistent way to interact with them.

The engine should not contain detection-specific logic or depend directly on individual rule implementations. Otherwise, introducing a new rule would require modifying the engine itself.

For example, brute-force detection and port-scan detection use different logic, but both need to receive events and return detection results.

## Decision

Use Python's `Protocol` to define a common interface that all detection rules must satisfy.

```python
class DetectionRule(Protocol):
    rule_id: str

    def evaluate(self, events: list[EventSchema]) -> Alert | None:
        ...
```

The DetectionEngine interacts with rules through this interface rather than depending on a specific implementation.

Each rule is responsible for its own detection logic. The engine is responsible for passing the relevant events to the rules and handling their results.

## Consequences

**Positive:**
- New detection rules can be introduced without changing the DetectionEngine.
- Detection logic remains separate from event orchestration.
- Rules can be tested independently.
- The engine can work with different rule implementations as long as they satisfy the interface.

**Trade-offs:**
- Every rule must follow the agreed interface.
- The engine relies on a consistent return contract.
- Rule-specific configuration and behaviour remain the responsibility of individual rules.

## Implementation

The `DetectionRule` Protocol is defined in `detection_engine.py` and used by the DetectionEngine to interact with registered rules.

The initial implementation uses `BruteForce` as the first rule registered with the engine.
