# AEGIS | Cybersecurity Engineering Research

**Public portfolio preview** · Python 3.11+ · SQLite · SIEM / SOAR / EDR · Threat Intelligence

AEGIS is an experimentally evaluated cybersecurity engineering research prototype developed as a final-year project. The full platform collects security telemetry, correlates incidents, and supports evidence-driven investigations. It is not a validated enterprise product.

This repository intentionally contains only a small, standalone SIEM demonstration. The full platform, deployment configuration, research datasets and experimental artifacts are not included.

## Architecture overview

```mermaid
flowchart LR
  A[Security logs and telemetry] --> B[Normalization and storage]
  B --> C[Detection and correlation]
  C --> D[Incident investigation]
  D --> E[Advisory recommendations]
  D --> F[Dashboard and reports]
  E --> G[Analyst-reviewed response]
```

The diagram describes the full research architecture, not the scope of this demo.

## Run the preview

Requires Python 3.11 or later. No third-party packages, internet access or elevated privileges are needed.

```bash
python siem_demo.py
python siem_demo.py --self-test
```

The demo creates synthetic SSH authentication failures using documentation-only IP addresses, parses those logs, stores events in an in-memory SQLite database and flags repeated failed logins. It never connects to a host, performs an attack, or changes firewall rules.

## Research principles

- Reproducible, pre-registered experiments and explicit limitations.
- Laboratory results are not real-world accuracy claims.
- Negative results are retained; machine-learning evidence is advisory.
- Disruptive actions in the full platform require safety controls and human approval.
- No external service receives private logs from this preview.

## Scope and status

| Component | Public preview |
| --- | --- |
| Authentication parsing and repeated-failure detection | Included |
| Synthetic test cases and SQLite storage | Included |
| SOAR, EDR, honeypots and full dashboard | Not distributed |
| Behavioural detection, threat intelligence and research evidence | Not distributed |

The five demo self-tests check basic functionality only. They are not a detection-accuracy evaluation. This preview has not received an independent security audit.

## License

No open-source license has been selected for this preview. The public repository is provided for portfolio review; publication does not include permission to redistribute the private platform.
