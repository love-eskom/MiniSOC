# ADR-001: Normalize Security Events

**Status:** Accepted  
**Date:** 23 August 2026  
**Author:** GK Thabethe

## Context

MiniSOC takes in security events from different sources such as Linux Auth log, firewall logs, and windows event logs. Each soure used it's own field names and text format

If detection rules read raw log lines directly, every new log format would force changes across the detection layer

## Decision

Convert all incoming telemetry into a single `EventSchema` dataclass before passing events to `StateCache`, detection rules, or `DetectionEngine`

Parsers extract source specific fields and map them into

`EventSchema` (`timestamp`, `event_type`, and optional `source_ip`, `destination_ip`, `destination_port`, `user`, and `status`)

The rules and the engine only work with those normalised fields.

## Consequences

**Positive**

- Detection rules don't need to know or understand raw log syntax
- Scalability, adding a new log source only requires a parser
- unit tests are simpler because of the use of one consistent model

**Trade-offs**

- Every new source will need a new parser and mapping of specific fields
- Very specific raw log details can be lost if they do not fit in `EventSchema` fields
- Parsers need careful handling because incosistency and bugs in `event_type` / `status` can effect every downstram relying on it

## Implementation Status

`EventSchema` lives in `src/minisoc/models/event.py`. Linux SSH parsing maps into it, and `BruteForce` filters on normalised fields such as `event_type == "SSH authentication"` and `status == "Failed"`.
