# Mini SOC Detection Lab

A Python-based blue-team portfolio project that simulates a small SOC workflow from log ingestion to analyst reporting. The lab parses Windows-style security logs, applies detection logic for common suspicious behaviors, maps findings to MITRE ATT&CK, and produces analyst-ready outputs in Markdown and CSV.

## Project Snapshot

- Focus: entry-level SOC analyst portfolio project
- Language: Python
- Log type: normalized Windows Security and Sysmon-style sample events
- Output: analyst report, findings CSV, ATT&CK mapping, workflow diagram
- Skills demonstrated:
  - log analysis
  - alert triage
  - detection engineering
  - ATT&CK mapping
  - reporting and documentation

## Project Goals

- Demonstrate entry-level SOC detection engineering skills
- Show log parsing and alert triage workflow in a clean, explainable way
- Produce documentation and outputs that look like a real analyst deliverable

## Detection Coverage

Version 1 detects:

- Repeated failed login spikes
- Suspicious PowerShell execution
- Unusual parent-child process behavior

## Why This Project Is Resume-Worthy

This project shows practical blue-team thinking without pretending to be a full enterprise SOC.

- It ingests and analyzes raw telemetry
- It produces deterministic findings from explainable rules
- It maps alerts to ATT&CK techniques
- It generates analyst-style reporting that can be discussed in interviews
- It is structured like a clean GitHub portfolio project rather than a random script dump

## Repository Layout

```text
mini-soc-detection-lab/
  README.md
  detections/
    detection_catalog.json
  diagrams/
    detection_flow.mmd
  docs/
    methodology.md
    mitre_attack_mapping.md
  reports/
    findings.csv
    incident_report.md
  sample_logs/
    windows_events.jsonl
  screenshots/
    README.md
  scripts/
    analyze_logs.py
```

## How It Works

1. Sample telemetry is loaded from `sample_logs/`.
2. The parser reads JSONL or CSV records and normalizes fields used by the detections.
3. Detection logic evaluates the log stream and builds structured findings.
4. Each finding is enriched with MITRE ATT&CK mappings from the detection catalog.
5. Outputs are written to:
   - `reports/findings.csv`
   - `reports/incident_report.md`

## Example Findings From the Sample Data

The included dataset currently produces:

- 1 repeated failed login spike
- 2 suspicious PowerShell detections
- 2 suspicious parent-child process detections

Sample notable events:

| Finding Type | Example |
| --- | --- |
| Failed Login Spike | 5 failed logons against `jsmith` from `203.0.113.10` in 10 minutes |
| Suspicious PowerShell | `powershell.exe -EncodedCommand ...` |
| Unusual Parent-Child | `WINWORD.EXE -> powershell.exe` |

## Detection Logic

### Repeated Failed Login Spike

Flags bursts of failed login activity from the same source IP to the same user within a short time window.

- Data points used:
  - event type
  - source IP
  - target user
  - timestamp
- Use case:
  - password spraying
  - credential stuffing
  - brute-force login attempts

### Suspicious PowerShell Execution

Flags PowerShell commands commonly associated with script execution, obfuscation, or remote payload retrieval.

- Indicators used:
  - `-enc`
  - `-encodedcommand`
  - `DownloadString`
  - `IEX`
  - `FromBase64String`
  - hidden window execution

### Unusual Parent-Child Process Behavior

Flags suspicious process chains such as Office applications launching command interpreters or scripting engines.

- Example chains:
  - `WINWORD.EXE` -> `powershell.exe`
  - `OUTLOOK.EXE` -> `cmd.exe`
  - `wscript.exe` -> `powershell.exe`

## How To Run

From the project root:

```powershell
python .\scripts\analyze_logs.py
```

Optional arguments:

```powershell
python .\scripts\analyze_logs.py `
  --input .\sample_logs\windows_events.jsonl `
  --report .\reports\incident_report.md `
  --csv .\reports\findings.csv
```

Expected console output:

```text
Processed 14 events
Generated 5 findings
CSV output: ...\reports\findings.csv
Report output: ...\reports\incident_report.md
```

## Example Output

Generated artifacts:

- [incident_report.md](./reports/incident_report.md)
- [findings.csv](./reports/findings.csv)
- [detection_flow.mmd](./diagrams/detection_flow.mmd)
- [methodology.md](./docs/methodology.md)
- [mitre_attack_mapping.md](./docs/mitre_attack_mapping.md)

## Recommended Screenshots For GitHub

Suggested screenshots to add to `screenshots/` before publishing widely:

- terminal output showing the analyzer run successfully
- GitHub preview of the Markdown incident report
- Mermaid diagram rendered in GitHub or VS Code
- CSV findings preview showing severity and ATT&CK mappings

See [screenshots/README.md](./screenshots/README.md) for a checklist.

## Interview Talking Points

- How the failed login logic distinguishes a spike from isolated authentication noise
- Why encoded PowerShell and download cradle indicators matter in SOC triage
- Why Office-to-shell process chains are high-signal parent-child anomalies
- How ATT&CK mapping helps standardize alert documentation and escalation context
- How this could be extended into Sigma rules or SIEM detections

## Next Version Ideas

- Add Linux authentication log support
- Add severity scoring by asset criticality
- Add Sigma-style rule exports
- Add Jupyter notebook exploration for hunting workflows
