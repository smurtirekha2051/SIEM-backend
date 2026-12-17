"""
Human-readable catalogue of the detections the engine can raise (see engine.py and rules.py).
Used by the ATT&CK coverage view; counts shown next to it always come from the Alert table.
"""
detection_catalog = [
    {"ruleId": "BRUTE_FORCE", "title": "Brute-force authentication", "tactic": "Credential Access", "technique": "T1110", "trigger": "Failed logins from one IP reach the threshold inside the detection window"},
    {"ruleId": "BRUTE_FORCE_SUCCESS", "title": "Successful login after brute force", "tactic": "Initial Access", "technique": "T1078", "trigger": "A successful login follows a brute-force burst from the same IP"},
    {"ruleId": "PORT_SCAN", "title": "Port scan", "tactic": "Discovery", "technique": "T1046", "trigger": "Many distinct destination ports contacted from one IP"},
    {"ruleId": "SQL_INJECTION", "title": "SQL injection attempt", "tactic": "Initial Access", "technique": "T1190", "trigger": "SQL injection signature in the message or request metadata"},
    {"ruleId": "XSS", "title": "Cross-site scripting attempt", "tactic": "Initial Access", "technique": "T1190", "trigger": "Script injection signature in the message or request metadata"},
    {"ruleId": "PATH_TRAVERSAL", "title": "Path traversal attempt", "tactic": "Initial Access", "technique": "T1190", "trigger": "Directory traversal signature in the message or request metadata"},
    {"ruleId": "COMMAND_INJECTION", "title": "Command injection / reverse shell", "tactic": "Execution", "technique": "T1059", "trigger": "Shell or reverse-shell signature in the message or request metadata"},
    {"ruleId": "MALWARE", "title": "Malware detected", "tactic": "Execution", "technique": "T1204", "trigger": "Event of type malware_detected"},
    {"ruleId": "PRIVILEGE_ESCALATION", "title": "Privilege escalation", "tactic": "Privilege Escalation", "technique": "T1068", "trigger": "Event of type privilege_escalation"},
    {"ruleId": "DATA_EXFILTRATION", "title": "Data exfiltration", "tactic": "Exfiltration", "technique": "T1048", "trigger": "Outbound bytes per host or IP exceed the configured threshold"},
    {"ruleId": "THREAT_INTEL_MATCH", "title": "Threat intelligence match", "tactic": "Command and Control", "technique": "T1071", "trigger": "IP, domain, URL, hash or email matches an active indicator"},
]
