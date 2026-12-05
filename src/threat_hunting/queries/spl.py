"""SPL query templates for Splunk threat hunting."""

from __future__ import annotations

from threat_hunting.models import QueryTemplate

SPL_TEMPLATES: list[QueryTemplate] = [
    # Execution
    QueryTemplate(
        name="Encoded PowerShell Commands",
        description="Detect PowerShell with encoded commands",
        technique_id="T1059.001",
        tactic="execution",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search (Image="*\\\\powershell.exe" OR Image="*\\\\pwsh.exe")
  (CommandLine="*-enc*" OR CommandLine="*-EncodedCommand*" OR CommandLine="*-ec*")
| table _time, ComputerName, User, ParentImage, CommandLine
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="WMI Remote Execution",
        description="Identify WMI-based remote command execution",
        technique_id="T1047",
        tactic="execution",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search Image="*\\\\wmic.exe" CommandLine="*process*call*create*"
| table _time, ComputerName, User, ParentImage, CommandLine
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    # Persistence
    QueryTemplate(
        name="Scheduled Task Creation",
        description="Monitor scheduled task creation events",
        technique_id="T1053.005",
        tactic="persistence",
        platform="splunk",
        data_source="Windows Security",
        query="""index=windows sourcetype="WinEventLog:Security" EventCode=4698
| spath output=TaskName path=EventData.TaskName
| spath output=TaskContent path=EventData.TaskContent
| table _time, ComputerName, Account_Name, TaskName, TaskContent
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="Registry Run Key Modification",
        description="Detect modifications to run keys",
        technique_id="T1547.001",
        tactic="persistence",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=13
| search TargetObject="*\\\\Run\\\\*" OR TargetObject="*\\\\RunOnce\\\\*"
| table _time, ComputerName, Image, TargetObject, Details
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    # Credential Access
    QueryTemplate(
        name="LSASS Process Access",
        description="Detect processes accessing LSASS memory",
        technique_id="T1003.001",
        tactic="credential-access",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=10
| search TargetImage="*\\\\lsass.exe"
| search NOT SourceImage IN ("*\\\\csrss.exe", "*\\\\MsMpEng.exe", "*\\\\wmiprvse.exe")
| table _time, ComputerName, SourceImage, TargetImage, GrantedAccess
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="Kerberoasting Activity",
        description="Detect Kerberoasting via TGS requests with RC4",
        technique_id="T1558.003",
        tactic="credential-access",
        platform="splunk",
        data_source="Windows Security",
        query="""index=windows sourcetype="WinEventLog:Security" EventCode=4769
| search Ticket_Encryption_Type=0x17
| search Service_Name!="*$"
| stats count as RequestCount, dc(Service_Name) as DistinctServices by Client_Address, Account_Name
| where RequestCount > 5 OR DistinctServices > 3
| sort -RequestCount""",
        parameters=["index", "timerange"],
    ),
    # Lateral Movement
    QueryTemplate(
        name="Unusual RDP Connections",
        description="Identify RDP logons from unexpected sources",
        technique_id="T1021.001",
        tactic="lateral-movement",
        platform="splunk",
        data_source="Windows Security",
        query="""index=windows sourcetype="WinEventLog:Security" EventCode=4624 Logon_Type=10
| search Source_Network_Address!="127.0.0.1" Source_Network_Address!="-"
| stats count as LogonCount, dc(ComputerName) as DistinctTargets by Source_Network_Address, Account_Name
| where DistinctTargets > 2
| sort -LogonCount""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="Admin Share Access",
        description="Detect access to administrative shares",
        technique_id="T1021.002",
        tactic="lateral-movement",
        platform="splunk",
        data_source="Windows Security",
        query="""index=windows sourcetype="WinEventLog:Security" EventCode=5140
| search (Share_Name="*C$*" OR Share_Name="*ADMIN$*" OR Share_Name="*IPC$*")
| search Subject_User_Name!="*$"
| table _time, ComputerName, Subject_User_Name, Share_Name, Source_Address
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    # Defense Evasion
    QueryTemplate(
        name="Security Tool Tampering",
        description="Detect attempts to disable security tools",
        technique_id="T1562.001",
        tactic="defense-evasion",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search (CommandLine="*Set-MpPreference*DisableRealtimeMonitoring*"
    OR CommandLine="*sc stop WinDefend*"
    OR CommandLine="*net stop MpsSvc*"
    OR CommandLine="*DisableAntiSpyware*")
| table _time, ComputerName, User, ParentImage, CommandLine
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="Event Log Clearing",
        description="Detect Windows event log clearing",
        technique_id="T1070.001",
        tactic="defense-evasion",
        platform="splunk",
        data_source="Windows Security",
        query="""index=windows sourcetype="WinEventLog:Security" EventCode=1102
| append [search index=windows EventCode=1 Image="*wevtutil.exe" CommandLine="*cl*"]
| table _time, ComputerName, Account_Name, CommandLine
| sort -_time""",
        parameters=["index", "timerange"],
    ),
    # Command and Control
    QueryTemplate(
        name="DNS Tunneling Detection",
        description="Identify DNS tunneling via long subdomain queries",
        technique_id="T1071.004",
        tactic="command-and-control",
        platform="splunk",
        data_source="DNS",
        query="""index=dns sourcetype="stream:dns"
| eval subdomain_length=len(mvindex(split(query, "."), 0))
| where subdomain_length > 25
| stats count as QueryCount, avg(subdomain_length) as AvgLength by src_ip, query
| where QueryCount > 50
| sort -QueryCount""",
        parameters=["index", "timerange"],
    ),
    QueryTemplate(
        name="Beaconing Pattern Detection",
        description="Identify periodic C2 callback patterns",
        technique_id="T1573.001",
        tactic="command-and-control",
        platform="splunk",
        data_source="Network Traffic",
        query="""index=network sourcetype="stream:tcp"
| where NOT cidrmatch("10.0.0.0/8", dest_ip) AND NOT cidrmatch("192.168.0.0/16", dest_ip)
| stats count as Connections, values(_time) as Times by src_ip, dest_ip, dest_port
| where Connections > 20
| sort -Connections""",
        parameters=["index", "timerange"],
    ),
    # Exfiltration
    QueryTemplate(
        name="Large Outbound Transfer",
        description="Detect large outbound data transfers",
        technique_id="T1048.003",
        tactic="exfiltration",
        platform="splunk",
        data_source="Network Traffic",
        query="""index=network sourcetype="stream:tcp"
| where NOT cidrmatch("10.0.0.0/8", dest_ip) AND NOT cidrmatch("192.168.0.0/16", dest_ip)
| stats sum(bytes_out) as TotalBytesSent by src_ip, dest_ip
| where TotalBytesSent > 104857600
| eval MB_Sent=round(TotalBytesSent/1048576, 2)
| sort -TotalBytesSent""",
        parameters=["index", "timerange"],
    ),
    # Impact
    QueryTemplate(
        name="Ransomware Precursor Activity",
        description="Detect shadow copy deletion and recovery disabling",
        technique_id="T1490",
        tactic="impact",
        platform="splunk",
        data_source="Sysmon",
        query="""index=windows sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| search (CommandLine="*vssadmin*delete*shadows*"
    OR CommandLine="*wmic*shadowcopy*delete*"
    OR CommandLine="*bcdedit*recoveryenabled*no*"
    OR CommandLine="*wbadmin*delete*catalog*")
| table _time, ComputerName, User, ParentImage, CommandLine
| sort -_time""",
        parameters=["index", "timerange"],
    ),
]


def get_spl_by_technique(technique_id: str) -> list[QueryTemplate]:
    return [q for q in SPL_TEMPLATES if q.technique_id == technique_id]


def get_spl_by_tactic(tactic: str) -> list[QueryTemplate]:
    tactic_lower = tactic.lower().replace(" ", "-").replace("_", "-")
    return [q for q in SPL_TEMPLATES if q.tactic == tactic_lower]


def format_spl_query(template: QueryTemplate) -> str:
    lines = [
        f"| {template.name}",
        f"| Technique: {template.technique_id} | Tactic: {template.tactic}",
        f"| {template.description}",
        "",
        template.query,
    ]
    return "\n".join(lines)
