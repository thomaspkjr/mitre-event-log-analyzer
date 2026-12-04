# MITRE ATT&CK Mapper

MITRE_MAPPER = {
    4625: {
        "Event name": "Failed Logon",
        "Tactic": "T1110",
        "Tactic name": "Brute Force",
        "Severity": "Medium",
    },
    4624: {
        "Event name": "Successful Logon",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Low",
    },
    4688: {
        "Event name": "Process creation",
        "Tactic": "T1059",
        "Tactic name": "Command and Scripting Interpreter",
        "Severity": "Medium",
    },
    4689: {
        "Event name": "Process termination",
        "Tactic": "T1059",
        "Tactic name": "Command and Scripting Interpreter",
        "Severity": "Low",
    },
    4720: {
        "Event name": "User account created",
        "Tactic": "T1136",
        "Tactic name": "Create Account",
        "Severity": "High",
    },
    4722: {
        "Event name": "User account enabled",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Medium",
    },
    4723: {
        "Event name": "User account password change",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Medium",
    },
    4724: {
        "Event name": "User account password reset",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Medium",
    },
    4725: {
        "Event name": "User account disabled",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Medium",
    },
    4726: {
        "Event name": "User account deleted",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "High",
    },
        4728: {
        "Event name": "User Added to Privileged Group",
        "Tactic": "T1098",
        "Tactic name": "Account Manipulation",
        "Severity": "High"
    },
    4729: {
        "Event name": "User Removed from Privileged Group",
        "Tactic": "T1098",
        "Tactic name": "Account Manipulation",
        "Severity": "High"
    },
    4732: {
        "Event name": "User Added to Security-Enabled Local Group",
        "Tactic": "T1098",
        "Tactic name": "Account Manipulation",
        "Severity": "High"
    },
    4733: {
        "Event name": "User Removed from Security-Enabled Local Group",
        "Tactic": "T1098",
        "Tactic name": "Account Manipulation",
        "Severity": "High"
    },
    4740: {
        "Event name": "User Account Locked Out",
        "Tactic": "T1078",
        "Tactic name": "Valid Accounts",
        "Severity": "Medium"
    },
    7045: {
        "Event name": "Service Installed",
        "Tactic": "T1050",
        "Tactic name": "New Service",
        "Severity": "High"
    },
}
def get_mitre_mapping(event_id):
    return MITRE_MAPPER.get(
        event_id,
        {
            "Event name": "Unknown Event",
            "Tactic": "N/A",
            "Tactic name": "Not Mapped",
            "Severity": "Unknown"
        }
    )
def is_known_event(event_id):
    return event_id in MITRE_MAPPER