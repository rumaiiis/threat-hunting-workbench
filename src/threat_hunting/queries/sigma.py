"""Sigma rule-based query generation."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class SigmaQueryTemplate:
    technique_id: str
    tactic: str
    title: str
    description: str
    logsource: dict[str, str]
    detection: dict[str, object]
    level: str = "medium"
    tags: list[str] = field(default_factory=list)


SIGMA_TEMPLATES: list[SigmaQueryTemplate] = [
    SigmaQueryTemplate(
        technique_id="T1059.001",
        tactic="execution",
        title="Suspicious Encoded PowerShell Command Line",
        description="Detects PowerShell execution with encoded command parameter",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection": {
                "Image|endswith": ["\\powershell.exe", "\\pwsh.exe"],
                "CommandLine|contains": ["-enc", "-EncodedCommand", "-ec"],
            },
            "condition": "selection",
        },
        level="high",
        tags=["attack.execution", "attack.t1059.001"],
    ),
    SigmaQueryTemplate(
        technique_id="T1003.001",
        tactic="credential-access",
        title="LSASS Memory Access",
        description="Detects process access to LSASS for credential dumping",
        logsource={"category": "process_access", "product": "windows"},
        detection={
            "selection": {"TargetImage|endswith": "\\lsass.exe"},
            "filter": {
                "SourceImage|endswith": [
                    "\\csrss.exe",
                    "\\MsMpEng.exe",
                    "\\wmiprvse.exe",
                ],
            },
            "condition": "selection and not filter",
        },
        level="critical",
        tags=["attack.credential-access", "attack.t1003.001"],
    ),
    SigmaQueryTemplate(
        technique_id="T1053.005",
        tactic="persistence",
        title="Scheduled Task Creation",
        description="Detects scheduled task creation via schtasks.exe",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection": {
                "Image|endswith": "\\schtasks.exe",
                "CommandLine|contains": "/create",
            },
            "condition": "selection",
        },
        level="medium",
        tags=["attack.persistence", "attack.t1053.005"],
    ),
    SigmaQueryTemplate(
        technique_id="T1021.001",
        tactic="lateral-movement",
        title="RDP Lateral Movement",
        description="Detects RDP logon events from unexpected sources",
        logsource={"product": "windows", "service": "security"},
        detection={
            "selection": {"EventID": 4624, "LogonType": 10},
            "filter": {"IpAddress": ["127.0.0.1", "-"]},
            "condition": "selection and not filter",
        },
        level="medium",
        tags=["attack.lateral-movement", "attack.t1021.001"],
    ),
    SigmaQueryTemplate(
        technique_id="T1562.001",
        tactic="defense-evasion",
        title="Disable Windows Defender",
        description="Detects attempts to disable Windows Defender real-time protection",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection": {
                "CommandLine|contains|all": [
                    "Set-MpPreference",
                    "DisableRealtimeMonitoring",
                ],
            },
            "condition": "selection",
        },
        level="high",
        tags=["attack.defense-evasion", "attack.t1562.001"],
    ),
    SigmaQueryTemplate(
        technique_id="T1070.001",
        tactic="defense-evasion",
        title="Windows Event Log Cleared",
        description="Detects clearing of Windows event logs",
        logsource={"product": "windows", "service": "security"},
        detection={
            "selection": {"EventID": 1102},
            "condition": "selection",
        },
        level="high",
        tags=["attack.defense-evasion", "attack.t1070.001"],
    ),
    SigmaQueryTemplate(
        technique_id="T1486",
        tactic="impact",
        title="Shadow Copy Deletion",
        description="Detects volume shadow copy deletion as ransomware precursor",
        logsource={"category": "process_creation", "product": "windows"},
        detection={
            "selection_vss": {
                "Image|endswith": "\\vssadmin.exe",
                "CommandLine|contains|all": ["delete", "shadows"],
            },
            "selection_wmic": {
                "Image|endswith": "\\wmic.exe",
                "CommandLine|contains|all": ["shadowcopy", "delete"],
            },
            "condition": "selection_vss or selection_wmic",
        },
        level="critical",
        tags=["attack.impact", "attack.t1486"],
    ),
]


def get_sigma_by_technique(technique_id: str) -> list[SigmaQueryTemplate]:
    return [s for s in SIGMA_TEMPLATES if s.technique_id == technique_id]


def render_sigma_yaml(template: SigmaQueryTemplate) -> str:
    """Render a Sigma template as YAML string."""
    import yaml

    rule = {
        "title": template.title,
        "description": template.description,
        "status": "experimental",
        "logsource": template.logsource,
        "detection": template.detection,
        "level": template.level,
        "tags": template.tags,
    }
    return yaml.dump(rule, default_flow_style=False, sort_keys=False)
