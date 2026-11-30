# MiniSOC

**BUILD • DETECT • DEFEND**

A Python-based security monitoring and detection engine designed to process security events, identify suspicious activity, and generate structured alerts.

MiniSOC is a hands-on cybersecurity engineering project focused on event normalisation, stateful detection, detection logic, and software testing.

## Project Overview

MiniSOC aims to demonstrate how security telemetry can be transformed into actionable detections through a modular detection pipeline.

The project emphasises:

- Modular architecture
- Normalised security events
- Stateful event analysis
- Rule-based detection
- Automated testing
- Documented architectural decisions

## Architecture

```text
Security Logs
     │
     ▼
Log Parsers
     │
     ▼
Event Normalisation
     │
     ▼
State Cache
     │
     ▼
Detection Engine
     │
     ▼
Detection Rules
     │
     ▼
Alerts
     │
     ▼
Reporting
```

## Current Development

### Implemented

- EventSchema for normalised security events
- Alert data model
- Abstract parser architecture
- Linux SSH authentication log parser
- Initial in-memory state cache
- Unit tests for core models and parser components

### In Progress

- Stateful event management
- Sliding-window event expiry
- Detection engine foundation
- SSH brute-force detection

## Planned Detection Rules

| Rule ID  | Detection                                                | Severity |
| -------- | -------------------------------------------------------- | -------- |
| RULE-101 | SSH brute-force attempts                                 | HIGH     |
| RULE-102 | Network port scanning                                    | MEDIUM   |
| RULE-103 | Successful authentication following brute-force activity | HIGH     |

Detection thresholds and time windows will be configurable where appropriate.

## Technology Stack

- Python
- Object-Oriented Programming
- Pytest
- Regular Expressions
- Git / GitHub

## Project Structure

```text
MiniSOC/
├── docs/
│   ├── adr/
│   ├── testing/
│   └── development/
├── src/
│   └── minisoc/
│       ├── models/
│       ├── parsers/
│       └── detection/
└── tests/
    ├── unit/
    └── integration/
```

## Testing

MiniSOC uses pytest for automated testing.

Tests are organised around individual component behaviour, edge cases, and integration between components.

Run the test suite:

```bash
pytest
```

## Development Philosophy

MiniSOC is being developed incrementally.

Each component is designed, implemented, tested, and documented before being integrated into the wider detection pipeline.

Architectural decisions are recorded in Architecture Decision Records (ADRs).

## Roadmap

- [x] Normalised event model
- [x] Alert model
- [x] Parser architecture
- [x] Linux SSH authentication parser
- [x] Stateful detection foundation
- [ ] SSH brute-force detection
- [ ] Port-scan detection
- [ ] Post-brute-force successful authentication detection
- [ ] Detection pipeline integration
- [ ] Alert reporting
- [ ] Additional telemetry sources
- [ ] Expanded documentation

## Disclaimer

MiniSOC is an educational and portfolio cybersecurity project intended for defensive security monitoring, detection engineering, and controlled lab environments.
