# ADR-002: Stateful Detection Architecture

- **Status:** Accepted
- **Date:** 2026-11-23
- **Decision area:** Detection Foundation

## 1. Context

MiniSOC needs to identify suspicious activity that cannot be detected by examining individual security events in isolation.

For example, a single failed SSH login may be harmless. However, multiple failed login attempts from the same source IP within a short period may indicate a brute-force attack.

The detection engine therefore needs to retain and evaluate relevant historical events.

## 2. Decision

MiniSOC will implement a stateful detection foundation consisting of:

- **State Cache:** Maintains relevant security event history, grouped by source IP address.
- **Sliding Window:** Retains events within a configurable time period and expires events outside that period.
- **Detection Rules:** Evaluate accumulated events against defined detection conditions and generate alerts when thresholds are reached.

## 3. Initial Configuration

The initial configuration for RULE-101 (SSH Brute Force Detection) is:

| Setting | Decision |
|---|---|
| State grouping | Source IP address |
| Time window | 300 seconds (5 minutes) |
| Detection threshold | 5 failed SSH authentication events |
| Event expiry | Remove events older than the active window |

## 4. Architectural Responsibilities

The State Cache is responsible for retaining relevant event history.

The Sliding Window is responsible for maintaining the active time period.

Detection Rules are responsible for interpreting the retained events and determining whether suspicious activity has occurred.

These responsibilities will remain separate to support maintainability, testing, and future detection rules.

## 5. Consequences

### Positive
- Enables detection of patterns across multiple events.
- Supports time-based detection rules.
- Allows events from different source IP addresses to be evaluated independently.
- Provides a foundation for additional stateful detection rules.

### Trade-offs
- Requires memory management and event expiry.
- Requires careful handling of event timestamps and time-window boundaries.
- Introduces additional complexity compared with stateless event evaluation.

## 6. Initial Scope

The first implementation will support the requirements of RULE-101.

Future rules, including port-scan detection and successful authentication following brute-force activity, will build on this foundation.

Persistent storage, distributed state management, and multi-host correlation are outside the initial scope.

## 7. Implementation Status

**Decision accepted. Implementation pending.**
