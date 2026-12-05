"""KQL query templates for Microsoft Sentinel threat hunting."""

from __future__ import annotations

from threat_hunting.models import QueryTemplate

KQL_TEMPLATES: list[QueryTemplate] = [
    # Execution
    QueryTemplate(
        name="Encoded PowerShell Commands",
        description="Detect PowerShell execution with encoded commands indicating potential obfuscation",
        technique_id="T1059.001",
        tactic="execution",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where NewProcessName endswith "powershell.exe" or NewProcessName endswith "pwsh.exe"
| where CommandLine has_any ("-enc", "-EncodedCommand", "-ec")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="WMI Remote Execution",
        description="Identify WMI-based remote command execution attempts",
        technique_id="T1047",
        tactic="execution",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where NewProcessName endswith "\\\\wmic.exe"
| where CommandLine has "process" and CommandLine has "call" and CommandLine has "create"
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="Mshta Execution",
        description="Detect mshta.exe running HTA files or inline VBScript for code execution",
        technique_id="T1218.005",
        tactic="execution",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where NewProcessName endswith "\\\\mshta.exe"
| where CommandLine has_any ("http", "javascript:", "vbscript:", ".hta")
| project TimeGenerated, Computer, Account, ParentProcessName, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    # Persistence
    QueryTemplate(
        name="Scheduled Task Creation",
        description="Monitor for scheduled task creation events that may indicate persistence",
        technique_id="T1053.005",
        tactic="persistence",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4698
| extend TaskContent = EventData
| project TimeGenerated, Computer, Account, TaskContent
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="Registry Run Key Modification",
        description="Detect modifications to registry run keys used for persistence",
        technique_id="T1547.001",
        tactic="persistence",
        platform="sentinel",
        data_source="SysmonEvent",
        query="""Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 13
| where EventData has_any ("\\\\Run\\\\", "\\\\RunOnce\\\\")
| parse EventData with * '<Data Name="TargetObject">' TargetObject '</Data>' *
| parse EventData with * '<Data Name="Details">' Details '</Data>' *
| project TimeGenerated, Computer, TargetObject, Details
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="New Service Installation",
        description="Identify newly installed services that could indicate persistence",
        technique_id="T1543.003",
        tactic="persistence",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""Event
| where Source == "Service Control Manager" and EventID == 7045
| parse EventData with * '<Data Name="ServiceName">' ServiceName '</Data>' *
| parse EventData with * '<Data Name="ImagePath">' ImagePath '</Data>' *
| project TimeGenerated, Computer, ServiceName, ImagePath
| where ImagePath !has "C:\\\\Windows\\\\System32"
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    # Credential Access
    QueryTemplate(
        name="LSASS Process Access",
        description="Detect processes accessing LSASS memory for credential dumping",
        technique_id="T1003.001",
        tactic="credential-access",
        platform="sentinel",
        data_source="SysmonEvent",
        query="""Event
| where Source == "Microsoft-Windows-Sysmon" and EventID == 10
| where EventData has "lsass.exe"
| parse EventData with * '<Data Name="SourceImage">' SourceImage '</Data>' *
| parse EventData with * '<Data Name="GrantedAccess">' GrantedAccess '</Data>' *
| where SourceImage !has_any ("csrss.exe", "wmiprvse.exe", "MsMpEng.exe")
| project TimeGenerated, Computer, SourceImage, GrantedAccess
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="Kerberoasting Activity",
        description="Detect potential Kerberoasting via excessive TGS requests with RC4 encryption",
        technique_id="T1558.003",
        tactic="credential-access",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| where ServiceName !endswith "$"
| summarize RequestCount = count(), DistinctServices = dcount(ServiceName) by IpAddress, Account, bin(TimeGenerated, 1h)
| where RequestCount > 5 or DistinctServices > 3
| order by RequestCount desc""",
        parameters=["timerange", "threshold"],
    ),
    # Discovery
    QueryTemplate(
        name="Domain Account Enumeration",
        description="Detect domain account enumeration via net.exe or LDAP queries",
        technique_id="T1087.002",
        tactic="discovery",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where NewProcessName has_any ("\\\\net.exe", "\\\\net1.exe")
| where CommandLine has_any ("user /domain", "group /domain", "localgroup")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    # Lateral Movement
    QueryTemplate(
        name="Unusual RDP Connections",
        description="Identify RDP logons from unexpected source hosts",
        technique_id="T1021.001",
        tactic="lateral-movement",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4624 and LogonType == 10
| where IpAddress != "127.0.0.1" and IpAddress != "-"
| summarize LogonCount = count(), DistinctTargets = dcount(Computer) by IpAddress, Account, bin(TimeGenerated, 1h)
| where DistinctTargets > 2
| order by LogonCount desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="Admin Share Access",
        description="Detect access to administrative network shares (C$, ADMIN$)",
        technique_id="T1021.002",
        tactic="lateral-movement",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 5140
| where ShareName has_any ("\\\\C$", "\\\\ADMIN$", "\\\\IPC$")
| where SubjectUserName != "-" and SubjectUserName !endswith "$"
| project TimeGenerated, Computer, SubjectUserName, ShareName, IpAddress
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    # Defense Evasion
    QueryTemplate(
        name="Security Tool Tampering",
        description="Detect attempts to disable or stop security services",
        technique_id="T1562.001",
        tactic="defense-evasion",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where CommandLine has_any (
    "Set-MpPreference -DisableRealtimeMonitoring",
    "sc stop WinDefend",
    "net stop MpsSvc",
    "Set-MpPreference -ExclusionPath",
    "reg add.*DisableAntiSpyware"
)
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    QueryTemplate(
        name="Event Log Clearing",
        description="Detect clearing of Windows event logs",
        technique_id="T1070.001",
        tactic="defense-evasion",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 1102
| project TimeGenerated, Computer, Account
| union (
    SecurityEvent
    | where EventID == 4688
    | where CommandLine has "wevtutil" and CommandLine has "cl"
    | project TimeGenerated, Computer, Account, CommandLine
)
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
    # Command and Control
    QueryTemplate(
        name="DNS Tunneling Detection",
        description="Identify potential DNS tunneling via high-entropy subdomain queries",
        technique_id="T1071.004",
        tactic="command-and-control",
        platform="sentinel",
        data_source="DnsEvents",
        query="""DnsEvents
| where QueryType in ("A", "TXT", "CNAME")
| extend SubdomainLength = strlen(tostring(split(Name, ".")[0]))
| where SubdomainLength > 25
| summarize QueryCount = count(), AvgSubdomainLength = avg(SubdomainLength) by ClientIP, tostring(split(Name, ".")[-2])
| where QueryCount > 50
| order by QueryCount desc""",
        parameters=["timerange", "subdomain_length_threshold"],
    ),
    QueryTemplate(
        name="Beaconing Pattern Detection",
        description="Identify periodic callback patterns indicative of C2 beaconing",
        technique_id="T1573.001",
        tactic="command-and-control",
        platform="sentinel",
        data_source="CommonSecurityLog",
        query="""CommonSecurityLog
| where DeviceAction == "allow"
| where DestinationIP !startswith "10." and DestinationIP !startswith "192.168."
| summarize Connections = count(), Times = make_list(TimeGenerated) by SourceIP, DestinationIP, DestinationPort, bin(TimeGenerated, 1h)
| where Connections > 20
| order by Connections desc""",
        parameters=["timerange"],
    ),
    # Exfiltration
    QueryTemplate(
        name="Large Outbound Data Transfer",
        description="Detect unusually large outbound data transfers that may indicate exfiltration",
        technique_id="T1048.003",
        tactic="exfiltration",
        platform="sentinel",
        data_source="CommonSecurityLog",
        query="""CommonSecurityLog
| where DeviceAction == "allow"
| where DestinationIP !startswith "10." and DestinationIP !startswith "192.168."
| summarize TotalBytesSent = sum(SentBytes) by SourceIP, DestinationIP, bin(TimeGenerated, 1h)
| where TotalBytesSent > 104857600
| order by TotalBytesSent desc""",
        parameters=["timerange", "bytes_threshold"],
    ),
    # Impact
    QueryTemplate(
        name="Ransomware Precursor Activity",
        description="Detect shadow copy deletion and recovery disabling as ransomware precursors",
        technique_id="T1490",
        tactic="impact",
        platform="sentinel",
        data_source="SecurityEvent",
        query="""SecurityEvent
| where EventID == 4688
| where CommandLine has_any (
    "vssadmin delete shadows",
    "wmic shadowcopy delete",
    "bcdedit /set {default} recoveryenabled no",
    "wbadmin delete catalog"
)
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc""",
        parameters=["timerange"],
    ),
]


def get_kql_by_technique(technique_id: str) -> list[QueryTemplate]:
    return [q for q in KQL_TEMPLATES if q.technique_id == technique_id]


def get_kql_by_tactic(tactic: str) -> list[QueryTemplate]:
    tactic_lower = tactic.lower().replace(" ", "-").replace("_", "-")
    return [q for q in KQL_TEMPLATES if q.tactic == tactic_lower]


def format_kql_query(template: QueryTemplate, timerange: str = "7d") -> str:
    """Format a KQL query with the given timerange."""
    lines = [
        f"// {template.name}",
        f"// Technique: {template.technique_id} | Tactic: {template.tactic}",
        f"// {template.description}",
        "",
        template.query,
    ]
    return "\n".join(lines)
