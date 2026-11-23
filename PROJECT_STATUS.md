# MiniSOC — Project Status & Developer Handover

**Project:** MiniSOC  
**Purpose:** Lightweight Python-based security monitoring and detection engine  
**Current phase:** Phase 1 — Core Engine Foundation  
**Current milestone:** Detection Foundation  
**Last updated:** 22 November 2026

## 1. Project objective

Build a modular security monitoring system that:

1. Ingests security logs.
2. Normalizes raw logs into a common event model.
3. Detects suspicious activity using reusable detection rules.
4. Generates alerts with supporting evidence.
5. Eventually produces useful security reports.

## 2. Completed components

| Component                   | Status      |
| --------------------------- | ----------- |
| EventSchema                 | Complete    |
| Alert model                 | Complete    |
| BaseParser abstraction      | Complete    |
| LinuxAuthParser             | Implemented |
| Parser unit tests           | Implemented |
| Model unit tests            | Implemented |
| ADR-001 Event Normalization | Existing    |

## 3. Current architecture

```text
Raw Linux authentication logs
            |
            v
      LinuxAuthParser
            |
            v
        EventSchema
            |
            v
     Detection Engine
            |
            v
          Alert
```

## 4. Current development phase

**Phase 1 — Core Engine Foundation**

Next objective: Detection Foundation.

Planned work:

- Review EventSchema fields.
- Design state cache.
- Implement sliding-window mechanism.
- Test event tracking and expiry.
- Build the reusable detection-rule architecture.

## 5. Planned detection rules

| Rule     | Detection objective                                         |
| -------- | ----------------------------------------------------------- |
| RULE-101 | Detect repeated failed SSH logins                           |
| RULE-102 | Detect port scanning                                        |
| RULE-103 | Detect successful authentication after brute-force activity |

## 6. Outstanding decisions

- Confirm EventSchema fields and types required by detection.
- Decide how event state is stored and expired.
- Define sliding-window behaviour and boundaries.
- Define how detection rules consume events.
- Define how alerts retain supporting evidence.

## 7. Development standards

Before each commit:

1. Implement a focused change.
2. Write or update tests.
3. Run the full test suite.
4. Review `git status`.
5. Inspect `git diff`.
6. Commit with a meaningful message.
7. Push to GitHub.

## 8. Next action

Inspect the existing EventSchema implementation and tests before changing the model. Confirm that the event fields support the three planned detection rules.
