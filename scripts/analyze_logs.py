"""Analyze sample security logs and generate SOC-style findings."""

from __future__ import annotations

import argparse
import csv
import json
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


FAILED_LOGIN_WINDOW_MINUTES = 10
FAILED_LOGIN_THRESHOLD = 5
SUSPICIOUS_POWERSHELL_TERMS = (
    "-enc",
    "-encodedcommand",
    "downloadstring",
    "iex",
    "frombase64string",
    "-windowstyle hidden",
)
SUSPICIOUS_PARENT_CHILD = {
    "winword.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe"},
    "excel.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe"},
    "outlook.exe": {"cmd.exe", "powershell.exe", "pwsh.exe", "mshta.exe"},
    "wscript.exe": {"powershell.exe", "cmd.exe"},
    "cscript.exe": {"powershell.exe", "cmd.exe"},
}


@dataclass
class Finding:
    detection_id: str
    title: str
    severity: str
    tactic: str
    technique: str
    technique_id: str
    timestamp: str
    host: str
    user: str
    source: str
    summary: str
    evidence: str


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Mini SOC Detection Lab.")
    root = Path(__file__).resolve().parents[1]
    parser.add_argument(
        "--input",
        default=str(root / "sample_logs" / "windows_events.jsonl"),
        help="Path to JSONL or CSV log file.",
    )
    parser.add_argument(
        "--catalog",
        default=str(root / "detections" / "detection_catalog.json"),
        help="Path to the detection catalog JSON file.",
    )
    parser.add_argument(
        "--report",
        default=str(root / "reports" / "incident_report.md"),
        help="Path to write the Markdown report.",
    )
    parser.add_argument(
        "--csv",
        default=str(root / "reports" / "findings.csv"),
        help="Path to write findings CSV output.",
    )
    return parser.parse_args()


def parse_timestamp(value: str) -> datetime:
    if value.endswith("Z"):
        value = value.replace("Z", "+00:00")
    return datetime.fromisoformat(value).astimezone(timezone.utc)


def load_catalog(path: Path) -> dict[str, dict[str, str]]:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def load_events(path: Path) -> list[dict[str, Any]]:
    if path.suffix.lower() == ".csv":
        with path.open("r", encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
    else:
        rows = []
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                rows.append(json.loads(line))

    for row in rows:
        row["_dt"] = parse_timestamp(str(row["timestamp"]))
        row["process_name"] = str(row.get("process_name", "")).lower()
        row["parent_process"] = str(row.get("parent_process", "")).lower()
        row["command_line"] = str(row.get("command_line", ""))
        row["event_type"] = str(row.get("event_type", "")).lower()
        row["status"] = str(row.get("status", "")).lower()
    rows.sort(key=lambda item: item["_dt"])
    return rows


def make_finding(
    detection_id: str,
    catalog: dict[str, dict[str, str]],
    *,
    timestamp: str,
    host: str,
    user: str,
    source: str,
    summary: str,
    evidence: str,
) -> Finding:
    entry = catalog[detection_id]
    return Finding(
        detection_id=detection_id,
        title=entry["title"],
        severity=entry["severity"],
        tactic=entry["tactic"],
        technique=entry["technique"],
        technique_id=entry["technique_id"],
        timestamp=timestamp,
        host=host,
        user=user,
        source=source,
        summary=summary,
        evidence=evidence,
    )


def detect_failed_login_spikes(
    events: list[dict[str, Any]],
    catalog: dict[str, dict[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        if event["event_type"] != "login_failed":
            continue
        key = (str(event.get("src_ip", "")), str(event.get("user", "")))
        grouped[key].append(event)

    window = timedelta(minutes=FAILED_LOGIN_WINDOW_MINUTES)
    for (src_ip, user), records in grouped.items():
        start = 0
        for end in range(len(records)):
            while records[end]["_dt"] - records[start]["_dt"] > window:
                start += 1
            burst = records[start : end + 1]
            if len(burst) >= FAILED_LOGIN_THRESHOLD:
                first = burst[0]
                last = burst[-1]
                findings.append(
                    make_finding(
                        "failed_login_spike",
                        catalog,
                        timestamp=last["timestamp"],
                        host=str(last.get("host", "")),
                        user=user,
                        source=src_ip,
                        summary=(
                            f"{len(burst)} failed logons observed for user {user} "
                            f"from source {src_ip} within {FAILED_LOGIN_WINDOW_MINUTES} minutes."
                        ),
                        evidence=(
                            f"Window {first['timestamp']} to {last['timestamp']}; "
                            f"event_id=4625; host={last.get('host', '')}"
                        ),
                    )
                )
                break

    return findings


def detect_suspicious_powershell(
    events: list[dict[str, Any]],
    catalog: dict[str, dict[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    for event in events:
        if event["process_name"] not in {"powershell.exe", "pwsh.exe"}:
            continue
        command_line = event["command_line"].lower()
        hits = [term for term in SUSPICIOUS_POWERSHELL_TERMS if term in command_line]
        if not hits:
            continue
        findings.append(
            make_finding(
                "suspicious_powershell",
                catalog,
                timestamp=event["timestamp"],
                host=str(event.get("host", "")),
                user=str(event.get("user", "")),
                source=str(event.get("parent_process", "")),
                summary=(
                    f"PowerShell execution on {event.get('host', '')} matched suspicious terms: "
                    f"{', '.join(hits)}."
                ),
                evidence=event["command_line"],
            )
        )
    return findings


def detect_unusual_parent_child(
    events: list[dict[str, Any]],
    catalog: dict[str, dict[str, str]],
) -> list[Finding]:
    findings: list[Finding] = []
    for event in events:
        parent = event["parent_process"]
        child = event["process_name"]
        if child not in SUSPICIOUS_PARENT_CHILD.get(parent, set()):
            continue
        findings.append(
            make_finding(
                "unusual_parent_child",
                catalog,
                timestamp=event["timestamp"],
                host=str(event.get("host", "")),
                user=str(event.get("user", "")),
                source=parent,
                summary=(
                    f"Suspicious process chain observed on {event.get('host', '')}: "
                    f"{parent} spawned {child}."
                ),
                evidence=event["command_line"],
            )
        )
    return findings


def write_csv(findings: list[Finding], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "detection_id",
        "title",
        "severity",
        "tactic",
        "technique",
        "technique_id",
        "timestamp",
        "host",
        "user",
        "source",
        "summary",
        "evidence",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for finding in findings:
            writer.writerow(finding.__dict__)


def render_report(findings: list[Finding], input_path: Path) -> str:
    counts: dict[str, int] = defaultdict(int)
    for finding in findings:
        counts[finding.severity] += 1

    lines = [
        "# Mini SOC Detection Lab Incident Report",
        "",
        "## Executive Summary",
        f"- Source file analyzed: `{input_path.name}`",
        f"- Total findings: **{len(findings)}**",
        f"- High severity findings: **{counts.get('high', 0)}**",
        f"- Medium severity findings: **{counts.get('medium', 0)}**",
        "",
        "## Detection Summary",
        "| Detection | Severity | Host | User | ATT&CK |",
        "| --- | --- | --- | --- | --- |",
    ]
    for finding in findings:
        lines.append(
            f"| {finding.title} | {finding.severity} | {finding.host} | {finding.user} | "
            f"{finding.technique_id} {finding.technique} |"
        )

    lines.extend(
        [
            "",
            "## Detailed Findings",
        ]
    )
    for index, finding in enumerate(findings, start=1):
        lines.extend(
            [
                f"### Finding {index}: {finding.title}",
                f"- Severity: **{finding.severity}**",
                f"- Timestamp: `{finding.timestamp}`",
                f"- Host: `{finding.host}`",
                f"- User: `{finding.user}`",
                f"- Source: `{finding.source}`",
                f"- ATT&CK: `{finding.technique_id}` - {finding.technique}",
                f"- Summary: {finding.summary}",
                f"- Evidence: `{finding.evidence}`",
                "",
            ]
        )

    lines.extend(
        [
            "## Analyst Assessment",
            "- Failed login activity suggests password spraying or repeated authentication abuse.",
            "- PowerShell findings indicate possible script-based execution or payload retrieval.",
            "- Parent-child anomalies align with common phishing and macro-driven execution paths.",
            "",
            "## Recommended Next Steps",
            "1. Validate whether the source IPs are known or expected.",
            "2. Review endpoint telemetry for the hosts that executed suspicious PowerShell commands.",
            "3. Investigate whether Office-driven command execution was tied to a user-opened document or email attachment.",
            "4. Reset impacted credentials and review recent successful logons where appropriate.",
        ]
    )
    return "\n".join(lines) + "\n"


def write_report(findings: list[Finding], path: Path, input_path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_report(findings, input_path), encoding="utf-8")


def main() -> None:
    args = parse_args()
    input_path = Path(args.input)
    catalog_path = Path(args.catalog)
    report_path = Path(args.report)
    csv_path = Path(args.csv)

    catalog = load_catalog(catalog_path)
    events = load_events(input_path)
    findings = []
    findings.extend(detect_failed_login_spikes(events, catalog))
    findings.extend(detect_suspicious_powershell(events, catalog))
    findings.extend(detect_unusual_parent_child(events, catalog))
    findings.sort(key=lambda item: (item.timestamp, item.detection_id))

    write_csv(findings, csv_path)
    write_report(findings, report_path, input_path)

    print(f"Processed {len(events)} events")
    print(f"Generated {len(findings)} findings")
    print(f"CSV output: {csv_path}")
    print(f"Report output: {report_path}")


if __name__ == "__main__":
    main()
