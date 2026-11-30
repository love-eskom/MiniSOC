# ADR-001: Normalize Security Events

- _Status:_ Accepted
- _Date:_ 2026-08-23
- _Decision area:_ Event Normalisation

## 1. Context

MiniSOC will ingest security telemetry from multiple heterogeneous sources, including Linux authentication logs, Windows Event Logs, firewall logs, and network telemetry.

Each source uses different field names, structures, and formats. Evaluating raw log entries directly across detection components would couple detection logic to individual log formats.

## 2. Decision

MiniSOC will convert all incoming security telemetry into a common `EventSchema` before passing events to the detection engine and downstream components.

## 3. Normalisation Scope

The initial normalisation approach focuses on:

| _Aspect_              | _Decision_                                                                      |
| --------------------- | ------------------------------------------------------------------------------- |
| Target representation | Common `EventSchema` model                                                      |
| Ingestion boundary    | Parsers normalise raw telemetry prior to detection                              |
| Source coupling       | Detection rules operate on normalised fields rather than raw log syntax         |
| Extension handling    | Source-specific details are accommodated through structured fields where needed |

## 4. Architectural Responsibilities

Parsers are responsible for extracting raw fields from source-specific formats and mapping them into `EventSchema`.

`EventSchema` is responsible for providing a consistent event structure across MiniSOC.

Detection components are responsible for evaluating normalised events without parsing raw log formats directly.

These responsibilities will remain separate to support maintainability, testing, and future telemetry sources.

## 5. Consequences

## Positive

- Detection rules become source-independent.
- Detection logic does not need to understand every raw log format.
- New telemetry sources can be added without rewriting existing detection rules.
- Unit and integration testing become more predictable because components consume a consistent model.

## Trade-offs

- Each new telemetry source requires a dedicated parser or normaliser.
- Some source-specific information may require extension fields or careful mapping.
- Normalisation can abstract away fine-grained raw fields if schemas are too rigid.

## 6. Initial Scope

The first implementation supports normalised event representation for initial log sources such as Linux SSH authentication events.

Additional log formats and broader multi-source ingestion pipelines will build on this foundation.

Distributed ingestion, external schema registries, and complex enrichment pipelines are outside the initial scope.

## 7. Implementation Status

_Decision accepted and implemented._
