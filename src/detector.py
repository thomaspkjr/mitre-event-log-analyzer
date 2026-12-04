# Create a detector to analyze events and determine if they are malicious based on MITRE ATT&CK mapping.

def detect_malicious_events(event_ids):
    # Create a list to store alerts for malicious events.
    alerts = []
    # Count the occurrences of specific event IDs that indicate malicious activity.
    failed_logons = event_ids.count(4625)
    privileged_events = event_ids.count(4728) + event_ids.count(4732)
    persistence_events = event_ids.count(7045)
    user_account_events = event_ids.count(4720) + event_ids.count(4725) + event_ids.count(4726)
    process_creation_events = event_ids.count(4688)
    password_change_events = event_ids.count(4723) + event_ids.count(4724)
    account_lockout_events = event_ids.count(4740)
    # Based on the counts of these events, determine if any of them indicate malicious activity and create alerts accordingly.
    if failed_logons >= 5:
        alerts.append({
            "Event name": "Multiple Failed Logon Attempts",
            "Tactic": "T1110",
            "Tactic name": "Brute Force",
            "Severity": "High",
            "Count": failed_logons
        })
    if privileged_events >= 1:
        alerts.append({
            "Event name": "Privileged Group Changes",
            "Tactic": "T1098",
            "Tactic name": "Account Manipulation",
            "Severity": "High",
            "Count": privileged_events
        })
    if persistence_events >= 1:
        alerts.append({
            "Event name": "Service Installation Detected",
            "Tactic": "T1050",
            "Tactic name": "New Service",
            "Severity": "High",
            "Count": persistence_events
        })
    if user_account_events >= 1:
        alerts.append({
            "Event name": "User Account Changes",
            "Tactic": "T1098",
            "Tactic name": "Account Manipulation",
            "Severity": "Medium",
            "Count": user_account_events
        })
    if process_creation_events >= 1:
        alerts.append({
            "Event name": "Process Creation",
            "Tactic": "T1059",
            "Tactic name": "Command and Scripting Interpreter",
            "Severity": "Medium",
            "Count": process_creation_events
        })
    if password_change_events >= 1:
        alerts.append({
            "Event name": "User Account Password Changes",
            "Tactic": "T1078",
            "Tactic name": "Valid Accounts",
            "Severity": "Medium",
            "Count": password_change_events
        })
    if account_lockout_events >= 1:
        alerts.append({
            "Event name": "User Account Lockouts",
            "Tactic": "T1078",
            "Tactic name": "Valid Accounts",
            "Severity": "Medium",
            "Count": account_lockout_events
        })
    # Return the list of alerts for malicious events.
    return alerts