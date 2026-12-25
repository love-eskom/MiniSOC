# ADR-002: Stateful Detection Architecture

- **Status:** Accepted
- **Date:** 23 November 2026
- **Author:** GK Thabethe

## Context

Some attacks only make sense across multiple events. One failed SSH login might be a typo while five from the same IP in few minutes might indicate a brute-force attack.

MiniSOC needs a way to remember events per source, forget old ones, and let rules check that history wihtout mixing different attackers together.

## Decision

Use a stateful detection setup with three clear parts:

- **State Cache** (`StateCache`): Stores recent events grouped by `source_ip`
- **Sliding Window**: Keeps events in a set time window (`window_seconds`, default `300`)

- **Detection Rules** Read the retained evenets for an IP and decide whether to raise an `Alert`

## Consequences

### Positive

- Detects multi-event attacks like SSH brute force (`RULE-101`)
- Keeps each `source_ip` isolated so unrealated traffic does not combine to reach a threshold
  -Keeps rule logic separate from each storage and expiry.

### Trade-offs

- Uses memory to hold recent events in process
- Requires careful timestamp and boundary handling (`>= cutoff`)

## Implementation Status

`StateCache` in `src/minisoc/detection/state_cache.py` stores `dict[str, list[EventSchema]]` and exposes `add_event`, `get_events`, and `expire_events`. Rules like `BruteForce` evaluate those events against their own thresholds.
