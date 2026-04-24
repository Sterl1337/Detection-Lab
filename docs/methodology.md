# Detection Methodology

## Scope

This lab focuses on small, explainable detections that a junior SOC analyst can understand and defend in an interview.

## Data Model

The sample log file uses normalized event records with fields such as:

- `timestamp`
- `host`
- `log_source`
- `event_type`
- `event_id`
- `user`
- `src_ip`
- `process_name`
- `parent_process`
- `command_line`
- `status`

## Detection Philosophy

The detections favor clarity over complexity.

- Failed login activity is grouped into a rolling time window.
- Suspicious PowerShell execution is driven by command-line indicators.
- Process chain detection is based on known-bad or uncommon parent-child relationships.

## Analyst Workflow

1. Review alert summary
2. Validate context from the underlying log records
3. Map the activity to ATT&CK
4. Assess severity and likely impact
5. Document findings and recommended next steps

## Limitations

- Uses sample data instead of a live SIEM pipeline
- Focuses on high-signal detections rather than exhaustive coverage
- Does not include endpoint containment or case management actions
