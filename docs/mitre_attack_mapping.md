# MITRE ATT&CK Mapping

| Detection | Tactic | Technique | Technique ID |
| --- | --- | --- | --- |
| Repeated Failed Login Spike | Credential Access | Brute Force | T1110 |
| Suspicious PowerShell Execution | Execution | Command and Scripting Interpreter: PowerShell | T1059.001 |
| Unusual Parent-Child Process Behavior | Execution | Command and Scripting Interpreter | T1059 |

## Notes

- Failed login spikes often indicate brute-force activity or password spraying against user accounts.
- Suspicious PowerShell usage is a common execution vector for download cradles, encoded payloads, and in-memory script execution.
- Unusual parent-child process chains are valuable for identifying phishing-driven execution and macro-enabled document abuse.
