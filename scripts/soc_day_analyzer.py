import csv
from collections import defaultdict
from datetime import datetime, timezone

from mitre_mapping import MITRE_MAPPING

# -------------------------
# Helpers
# -------------------------

def load_csv(path):
    with open(path, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))

def now_utc():
    return datetime.now(timezone.utc)

# -------------------------
# Risk Model Configuration
# -------------------------

RISK_WEIGHTS = {
    "Endpoint": 2,
    "Identity": 3,
    "Network": 3,
    "Phishing": 2
}

SEVERITY_LEVELS = [
    (9, "Critical"),
    (7, "High"),
    (5, "Medium"),
    (0, "Low")
]

VULN_MULTIPLIERS = {
    "MFA Disabled": 1.3,
    "Outdated AV Signatures": 1.2
}

# -------------------------
# Main Logic
# -------------------------

def main():
    endpoint_logs = load_csv("../logs/endpoint_logs.csv")
    identity_logs = load_csv("../logs/identity_logs.csv")
    network_logs = load_csv("../logs/network_logs.csv")
    phishing_logs = load_csv("../logs/phishing_reports.csv")
    vuln_context = load_csv("../logs/vulnerability_context.csv")

    user_signals = defaultdict(set)
    user_multiplier = defaultdict(lambda: 1.0)

    # -------------------------
    # Collect Risk Signals
    # -------------------------

    for log in endpoint_logs:
        if log.get("severity") in ["High", "Critical"]:
            user_signals[log["user"]].add("Endpoint")

    for log in identity_logs:
        if log.get("severity") in ["High", "Critical"]:
            user_signals[log["user"]].add("Identity")

    for log in network_logs:
        if log.get("severity") in ["High", "Critical"]:
            user_signals[log["user"]].add("Network")

    for log in phishing_logs:
        if log.get("severity") in ["High", "Critical"]:
            user_signals[log["user"]].add("Phishing")

    # -------------------------
    # Apply Vulnerability Context
    # -------------------------

    for vuln in vuln_context:
        asset = vuln.get("asset_name")
        issue = vuln.get("weakness_type")
        risk = vuln.get("risk_level")

        if risk in ["High", "Critical"] and issue in VULN_MULTIPLIERS:
            user_multiplier[asset] *= VULN_MULTIPLIERS[issue]

    # -------------------------
    # Score Calculation + MITRE
    # -------------------------

    results = []

    for user, signals in user_signals.items():
        base_score = sum(RISK_WEIGHTS[s] for s in signals)
        final_score = round(base_score * user_multiplier[user], 1)

        severity = "Low"
        for threshold, label in SEVERITY_LEVELS:
            if final_score >= threshold:
                severity = label
                break

        classification = "Monitor"
        if final_score >= 9:
            classification = "Incident"
        elif final_score >= 5:
            classification = "Escalation"

        mitre_data = []
        for s in signals:
            mapping = MITRE_MAPPING.get(s)
            if mapping:
                mitre_data.append({
                    "vector": s,
                    "tactic": mapping["tactic"],
                    "techniques": mapping["techniques"]
                })

        results.append({
            "user": user,
            "signals": sorted(signals),
            "score": final_score,
            "severity": severity,
            "classification": classification,
            "mitre": mitre_data
        })

    # -------------------------
    # Output to Console
    # -------------------------

    print("\n[+] Correlated User Risk Assessment\n")

    for r in results:
        print(f"{r['user']}")
        print(f"  Signals        : {', '.join(r['signals'])}")
        print(f"  Risk Score     : {r['score']}")
        print(f"  Severity       : {r['severity']}")
        print(f"  Classification : {r['classification']}\n")

    # -------------------------
    # Write Reports
    # -------------------------

    write_shift_summary(results)
    write_incident_reports(results)

    # -------------------------
    # Stats
    # -------------------------

    print("[+] Logs loaded")
    print(f"Endpoint logs       : {len(endpoint_logs)}")
    print(f"Identity logs       : {len(identity_logs)}")
    print(f"Network logs        : {len(network_logs)}")
    print(f"Phishing reports    : {len(phishing_logs)}")
    print(f"Vulnerability ctx   : {len(vuln_context)}")

# -------------------------
# Reporting
# -------------------------

def write_shift_summary(results):
    path = "../outputs/shift_summary.txt"
    with open(path, "w", encoding="utf-8") as f:
        f.write("SOC SHIFT SUMMARY\n")
        f.write("=================\n")
        f.write(f"Generated: {now_utc()}\n\n")

        incidents = [r for r in results if r["classification"] == "Incident"]
        escalations = [r for r in results if r["classification"] == "Escalation"]

        f.write(f"Total Incidents   : {len(incidents)}\n")
        f.write(f"Total Escalations : {len(escalations)}\n\n")

        for r in incidents:
            f.write(f"[INCIDENT] {r['user']} | {r['severity']} | Score {r['score']}\n")

        for r in escalations:
            f.write(f"[ESCALATION] {r['user']} | {r['severity']} | Score {r['score']}\n")

def write_incident_reports(results):
    for r in results:
        if r["classification"] != "Incident":
            continue

        path = f"../outputs/incident_report_{r['user']}.txt"
        with open(path, "w", encoding="utf-8") as f:
            f.write("SOC INCIDENT REPORT\n")
            f.write("===================\n")
            f.write(f"Generated: {now_utc()}\n\n")
            f.write(f"User: {r['user']}\n")
            f.write(f"Risk Vectors: {', '.join(r['signals'])}\n")
            f.write(f"Risk Score: {r['score']}\n")
            f.write(f"Severity: {r['severity']}\n\n")

            f.write("MITRE ATT&CK Mapping:\n")
            for m in r["mitre"]:
                f.write(f"- {m['vector']} → {m['tactic']}\n")
                for t in m["techniques"]:
                    f.write(f"  - {t[0]}: {t[1]}\n")
            f.write("\n")

            f.write("Assessment:\n")
            f.write("Multi-vector correlated activity indicates a confirmed security incident.\n\n")

            f.write("Recommended Actions:\n")
            f.write("- Disable or restrict affected account\n")
            f.write("- Force credential reset\n")
            f.write("- Isolate impacted endpoints\n")
            f.write("- Block related IPs/domains\n")
            f.write("- Perform forensic review\n")

# -------------------------

if __name__ == "__main__":
    main()
