"""Demo mode with synthetic hunt data."""

from __future__ import annotations

import os
import tempfile
from datetime import datetime, timedelta

from threat_hunting.models import (
    Evidence,
    EvidenceType,
    Finding,
    FindingSeverity,
    Hunt,
    HuntOutcome,
    HuntStatus,
    Hypothesis,
)
from threat_hunting.reporter import generate_report


def create_demo_hunt() -> Hunt:
    """Create a fully populated demo hunt with synthetic data."""
    base_time = datetime(2026, 11, 15, 9, 0, 0)

    hunt = Hunt(
        id=1,
        name="Hunt: Lateral Movement via RDP and Credential Reuse",
        hypothesis="An adversary is using compromised credentials to move laterally via RDP between internal hosts",
        tactic="lateral-movement",
        status=HuntStatus.COMPLETED,
        outcome=HuntOutcome.CONFIRMED,
        analyst="Threat Hunter",
        technique_ids=["T1021.001", "T1078.002", "T1003.001"],
        data_sources=["Windows Security Event Log", "Sysmon", "Network Flow Data"],
        tags=["lateral-movement", "rdp", "credential-reuse", "priority-high"],
        created_at=base_time.isoformat(),
        updated_at=(base_time + timedelta(days=3)).isoformat(),
        closed_at=(base_time + timedelta(days=3)).isoformat(),
    )

    hunt.hypotheses = [
        Hypothesis(
            id=1,
            hunt_id=1,
            statement="Adversary is using RDP for lateral movement between internal hosts",
            tactic="lateral-movement",
            technique_id="T1021.001",
            technique_name="Remote Desktop Protocol",
            rationale="Multiple RDP sessions observed from non-admin workstations to servers during off-hours",
            data_sources=["Security Event Log 4624", "Network Flow Data"],
            status="confirmed",
            created_at=base_time.isoformat(),
        ),
        Hypothesis(
            id=2,
            hunt_id=1,
            statement="Compromised domain credentials are being reused across multiple hosts",
            tactic="credential-access",
            technique_id="T1078.002",
            technique_name="Valid Accounts: Domain Accounts",
            rationale="Same account authenticating to 7 hosts in 30 minutes is anomalous for this user",
            data_sources=["Security Event Log 4624/4625", "Active Directory Logs"],
            status="confirmed",
            created_at=(base_time + timedelta(hours=2)).isoformat(),
        ),
        Hypothesis(
            id=3,
            hunt_id=1,
            statement="LSASS was dumped on the initially compromised workstation",
            tactic="credential-access",
            technique_id="T1003.001",
            technique_name="LSASS Memory",
            rationale="Credential reuse pattern suggests credentials were harvested from memory",
            data_sources=["Sysmon Event ID 10"],
            status="confirmed",
            created_at=(base_time + timedelta(hours=4)).isoformat(),
        ),
    ]

    hunt.evidence = [
        Evidence(
            id=1,
            hunt_id=1,
            source="Sentinel KQL Query",
            evidence_type=EvidenceType.QUERY_RESULT,
            description="4624 Logon Type 10 events from ws-pc-042.corp.test - 23 RDP sessions to 7 unique servers in 30 minutes",
            tags=["rdp", "lateral-movement", "anomaly"],
            timestamp=(base_time + timedelta(hours=1)).isoformat(),
            metadata={"query": "SecurityEvent | where EventID == 4624 and LogonType == 10", "result_count": 23},
        ),
        Evidence(
            id=2,
            hunt_id=1,
            source="Sysmon Event ID 10",
            evidence_type=EvidenceType.LOG,
            description="procdump.exe accessed lsass.exe on ws-pc-042.corp.test at 08:47 UTC - GrantedAccess 0x1FFFFF",
            tags=["credential-dumping", "lsass", "critical"],
            timestamp=(base_time + timedelta(hours=2)).isoformat(),
            metadata={"source_image": "C:\\temp\\procdump64.exe", "granted_access": "0x1FFFFF"},
        ),
        Evidence(
            id=3,
            hunt_id=1,
            source="Network Flow Analysis",
            evidence_type=EvidenceType.LOG,
            description="RDP traffic (port 3389) from ws-pc-042 to srv-dc01, srv-fs02, srv-app03, srv-db04 between 09:00-09:30",
            tags=["rdp", "network-flow", "lateral-movement"],
            timestamp=(base_time + timedelta(hours=3)).isoformat(),
            metadata={"source_ip": "192.0.2.42", "destinations": ["192.0.2.10", "192.0.2.20", "192.0.2.30", "192.0.2.40"]},
        ),
        Evidence(
            id=4,
            hunt_id=1,
            source="Active Directory Audit",
            evidence_type=EvidenceType.QUERY_RESULT,
            description="Account svc-backup authenticated to 7 hosts in 30 minutes - normal baseline is 1-2 hosts per day",
            tags=["credential-reuse", "anomaly"],
            timestamp=(base_time + timedelta(hours=4)).isoformat(),
            metadata={"account": "svc-backup", "hosts_accessed": 7, "baseline": 2},
        ),
        Evidence(
            id=5,
            hunt_id=1,
            source="Endpoint Forensics",
            evidence_type=EvidenceType.FILE,
            description="Memory dump artifact from ws-pc-042 containing procdump64.exe in C:\\temp\\",
            tags=["forensic-artifact", "malware"],
            timestamp=(base_time + timedelta(hours=5)).isoformat(),
            metadata={"file_path": "C:\\temp\\procdump64.exe", "sha256": "a1b2c3d4e5f6..."},
        ),
        Evidence(
            id=6,
            hunt_id=1,
            source="SIEM Correlation",
            evidence_type=EvidenceType.QUERY_RESULT,
            description="No failed logon attempts (4625) preceding the successful lateral sessions - credentials were valid",
            tags=["correlation", "credential-reuse"],
            timestamp=(base_time + timedelta(hours=6)).isoformat(),
            metadata={"query": "SecurityEvent | where EventID == 4625", "result_count": 0},
        ),
        Evidence(
            id=7,
            hunt_id=1,
            source="Analyst Note",
            evidence_type=EvidenceType.NOTE,
            description="Timeline reconstruction confirms credential dump at 08:47, followed by lateral RDP sessions starting at 09:02. Attack dwell time before detection: approximately 4 hours.",
            tags=["timeline", "summary"],
            timestamp=(base_time + timedelta(hours=7)).isoformat(),
        ),
    ]

    hunt.findings = [
        Finding(
            id=1,
            hunt_id=1,
            title="LSASS credential dumping via procdump on ws-pc-042",
            description="procdump64.exe was used to dump LSASS process memory on ws-pc-042.corp.test at 08:47 UTC. The tool was staged in C:\\temp\\ and executed with full access rights (0x1FFFFF). This provided the attacker with plaintext credentials and NTLM hashes for domain accounts cached on the workstation.",
            severity=FindingSeverity.CRITICAL,
            technique_id="T1003.001",
            evidence_ids=[2, 5],
            recommendation="Deploy Credential Guard on all workstations. Enable LSASS protection (RunAsPPL). Block procdump and similar tools via application control policy.",
            created_at=(base_time + timedelta(days=1)).isoformat(),
        ),
        Finding(
            id=2,
            hunt_id=1,
            title="Lateral movement via RDP to 7 servers using compromised service account",
            description="The svc-backup domain account was used to establish RDP sessions to 7 internal servers within a 30-minute window. This account normally accesses 1-2 hosts per day for backup operations. The lateral movement pattern indicates the attacker used credentials harvested from the LSASS dump.",
            severity=FindingSeverity.HIGH,
            technique_id="T1021.001",
            evidence_ids=[1, 3, 4],
            recommendation="Implement tiered administration. Restrict RDP access to jump servers only. Enable NLA and monitor for anomalous RDP session patterns.",
            created_at=(base_time + timedelta(days=1)).isoformat(),
        ),
        Finding(
            id=3,
            hunt_id=1,
            title="Service account credential reuse across multiple hosts",
            description="The svc-backup account credentials were valid across all 7 targeted servers, indicating shared credentials and lack of credential segmentation. No failed authentication attempts preceded the lateral sessions.",
            severity=FindingSeverity.HIGH,
            technique_id="T1078.002",
            evidence_ids=[4, 6],
            recommendation="Implement unique credentials per service account per host where possible. Deploy LAPS for local admin accounts. Review service account permissions and reduce to least privilege.",
            created_at=(base_time + timedelta(days=2)).isoformat(),
        ),
        Finding(
            id=4,
            hunt_id=1,
            title="Missing detection rule for LSASS access via procdump",
            description="No SIEM detection rule triggered when procdump accessed LSASS memory. While Sysmon Event ID 10 captured the access, no correlation rule existed to generate an alert. The activity was only discovered during proactive hunting.",
            severity=FindingSeverity.MEDIUM,
            technique_id="T1003.001",
            evidence_ids=[2],
            recommendation="Deploy Sigma rule for Sysmon Event ID 10 targeting lsass.exe with high-privilege access masks. Set severity to critical for immediate SOC triage.",
            created_at=(base_time + timedelta(days=2)).isoformat(),
        ),
    ]

    return hunt


def run_demo(output_path: str = "demo_report.html") -> str:
    """Generate a demo report with synthetic hunt data."""
    hunt = create_demo_hunt()
    report_html = generate_report(hunt)

    with open(output_path, "w") as f:
        f.write(report_html)

    return output_path
