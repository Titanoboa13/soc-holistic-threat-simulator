# SOC Holistic Threat Simulator

## Overview

This project simulates a full-day **Security Operations Center (SOC)** workflow by correlating multiple security telemetry sources to identify **escalations** and **confirmed security incidents**.

Unlike single-log analysis projects, this simulator reflects how modern SOC teams operate by correlating multiple weak signals into actionable intelligence across different security domains.

The primary goal is to model **real SOC decision-making**, not just log parsing or alert counting.

---

## SOC Use Case

This simulator represents a realistic **Tier-1 → Tier-2 SOC workflow**, including:

- Detection of suspicious activity across multiple security domains  
- Correlation of low-fidelity alerts into meaningful risk narratives  
- Differentiation between escalations and confirmed incidents  
- Risk-based prioritization using scoring and asset context  
- Shift-level reporting and incident documentation  

The logic mirrors enterprise SOC environments such as **telecom operators, MSSPs, and corporate blue teams**.

---

## Project Structure

```text
soc-holistic-threat-simulator/
├── logs/
│   ├── endpoint_logs.csv
│   ├── identity_logs.csv
│   ├── network_logs.csv
│   ├── phishing_reports.csv
│   └── vulnerability_context.csv
│
├── scripts/
│   ├── soc_day_analyzer.py
│   └── mitre_mapping.py
│
├── outputs/
│   ├── shift_summary.txt
│   └── incident_report_<user>.txt
│
└── README.md


## Data Sources Simulated
Endpoint Logs

Process execution telemetry including:

PowerShell abuse

LOLBins usage (e.g. mshta.exe)

Encoded or suspicious command execution

Identity Logs

Authentication-related activity such as:

High-risk logins

MFA bypass attempts

Suspicious source IP usage

Network Logs

Outbound network connections highlighting:

Unknown or suspicious domains

Command-and-control style traffic

Phishing Reports

User-reported phishing activity including:

Malicious email interaction

Credential submission events

Vulnerability Context

Asset-level weaknesses that increase risk impact, such as:

Disabled MFA

Outdated security tooling

Weak security posture indicators

Correlation & Risk Scoring Logic

Each user is evaluated across multiple risk vectors:

Endpoint

Identity

Network

Phishing

Each vector contributes to a base risk score, which is then adjusted using asset vulnerability context multipliers.

Decision Rules

2 risk vectors / Medium score → Escalation (Tier-2 review required)

3 or more risk vectors / High score → Confirmed Incident

This approach reflects how SOC analysts move from isolated alerts to high-confidence incidents.

MITRE ATT&CK Mapping

Detected activities are mapped to MITRE ATT&CK tactics and techniques using mitre_mapping.py.

This enables:

Standardized threat classification

Improved analyst context during investigations

Alignment with enterprise detection frameworks

MITRE mapping is included as part of the incident analysis workflow.

Output Artifacts
Shift Summary

End-of-shift overview including:

Total incidents

Total escalations

Risk scores and severity levels

Clear, handover-ready format

Incident Reports

Generated per confirmed incident and include:

Affected user

Correlated risk vectors

Risk score and severity

SOC assessment

Recommended response actions

Example Output
[INCIDENT] admin
Signals        : Endpoint, Identity, Network, Phishing
Risk Score     : 10.4
Severity       : Critical
Classification : Incident

[ESCALATION] user1
Signals        : Endpoint, Network
Risk Score     : 5.8
Severity       : Medium
Classification : Escalation


## Skills Demonstrated

SOC alert correlation across multiple security domains

Risk-based incident prioritization

Identity-driven threat detection

Vulnerability-aware impact assessment

MITRE ATT&CK mapping and threat modeling

Incident vs escalation decision-making

Shift-based SOC reporting and documentation

## Why This Project Matters

This project demonstrates how SOC analysts think, not just how they write code:

Prioritization under uncertainty

Signal correlation instead of alert fatigue

Clear documentation for handover and response

Awareness of real-world SOC workflows

It reflects a blue team / SOC analyst mindset, focusing on operational reality rather than isolated tooling.
