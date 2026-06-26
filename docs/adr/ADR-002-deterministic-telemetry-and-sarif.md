# ADR-002: Deterministic Telemetry and SIEM/SARIF Interoperability

## Status
Accepted

## Context
Ad-hoc text output is difficult to ingest into enterprise SIEMs (Elastic, Splunk, Sentinel) or GitHub Code Scanning pull-request annotations.

## Decision
Standardize all alerts and telemetry around typed dataclasses with deterministic serialization to JSON, Elastic Common Schema (ECS), RFC 5424 Syslog, MITRE ATT&CK Navigator v4.5 layers, and SARIF 2.1.0 where applicable.

## Consequences
- CI pipelines and SOC playbooks consume machine-readable outputs without fragile regex scraping.
