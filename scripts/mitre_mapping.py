MITRE_MAPPING = {
    "Endpoint": {
        "tactic": "Execution",
        "techniques": [
            ("T1059", "Command and Scripting Interpreter"),
            ("T1218", "Signed Binary Proxy Execution")
        ]
    },
    "Identity": {
        "tactic": "Credential Access",
        "techniques": [
            ("T1110", "Brute Force"),
            ("T1078", "Valid Accounts")
        ]
    },
    "Network": {
        "tactic": "Command and Control",
        "techniques": [
            ("T1071", "Application Layer Protocol"),
            ("T1043", "Commonly Used Port")
        ]
    },
    "Phishing": {
        "tactic": "Initial Access",
        "techniques": [
            ("T1566", "Phishing")
        ]
    }
}
