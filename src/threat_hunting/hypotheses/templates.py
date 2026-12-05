"""Pre-built hypothesis templates mapped to MITRE ATT&CK tactics."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class HypothesisTemplate:
    id: str
    tactic: str
    tactic_id: str
    technique_id: str
    technique_name: str
    hypothesis: str
    rationale: str
    data_sources: list[str] = field(default_factory=list)
    indicators: list[str] = field(default_factory=list)
    hunt_steps: list[str] = field(default_factory=list)


HYPOTHESIS_TEMPLATES: list[HypothesisTemplate] = [
    # Initial Access
    HypothesisTemplate(
        id="HYP-IA-001",
        tactic="initial-access",
        tactic_id="TA0001",
        technique_id="T1566.001",
        technique_name="Phishing: Spearphishing Attachment",
        hypothesis="An adversary delivered a malicious attachment via email to establish initial access",
        rationale="Spearphishing remains the most common initial access vector; email gateway logs and endpoint telemetry can reveal attachment-based delivery",
        data_sources=["Email Gateway Logs", "Endpoint Process Creation", "File Creation Events"],
        indicators=["Suspicious attachment extensions (.iso, .lnk, .hta)", "Macro-enabled Office documents", "Password-protected archives"],
        hunt_steps=["Query email gateway for attachments with suspicious extensions", "Correlate with endpoint process creation events", "Check for child processes spawned from Office applications"],
    ),
    HypothesisTemplate(
        id="HYP-IA-002",
        tactic="initial-access",
        tactic_id="TA0001",
        technique_id="T1566.002",
        technique_name="Phishing: Spearphishing Link",
        hypothesis="An adversary used a phishing link to redirect users to a credential harvesting or payload delivery page",
        rationale="URL-based phishing bypasses attachment scanning; proxy logs and DNS queries reveal connections to known phishing infrastructure",
        data_sources=["Proxy Logs", "DNS Queries", "Email Gateway Logs"],
        indicators=["Newly registered domains", "URL shorteners in email", "Domains with typosquatting patterns"],
        hunt_steps=["Search proxy logs for connections to newly registered domains", "Identify email messages containing URL shorteners", "Cross-reference with threat intel feeds"],
    ),
    # Execution
    HypothesisTemplate(
        id="HYP-EX-001",
        tactic="execution",
        tactic_id="TA0002",
        technique_id="T1059.001",
        technique_name="PowerShell",
        hypothesis="An adversary is using PowerShell for command execution with encoded or obfuscated commands",
        rationale="PowerShell is the most abused living-off-the-land binary; encoded commands and bypass flags are strong indicators of malicious use",
        data_sources=["Process Creation Logs", "PowerShell Script Block Logging", "Module Logging"],
        indicators=["-EncodedCommand flag", "-ExecutionPolicy Bypass", "IEX/Invoke-Expression", "Net.WebClient download cradles"],
        hunt_steps=["Search for PowerShell processes with -enc or -EncodedCommand", "Look for execution policy bypass flags", "Decode Base64 encoded commands", "Check for download cradle patterns"],
    ),
    HypothesisTemplate(
        id="HYP-EX-002",
        tactic="execution",
        tactic_id="TA0002",
        technique_id="T1059.003",
        technique_name="Windows Command Shell",
        hypothesis="An adversary is chaining cmd.exe commands to perform reconnaissance or deploy payloads",
        rationale="Chained cmd.exe commands from unexpected parent processes indicate potential compromise",
        data_sources=["Process Creation Logs", "Command Line Auditing"],
        indicators=["cmd.exe spawned from Office apps", "Long command lines with pipes", "Use of for /f loops"],
        hunt_steps=["Query process trees for cmd.exe with unusual parents", "Search for command lines exceeding 500 characters", "Look for cmd.exe chains using && or || operators"],
    ),
    HypothesisTemplate(
        id="HYP-EX-003",
        tactic="execution",
        tactic_id="TA0002",
        technique_id="T1047",
        technique_name="Windows Management Instrumentation",
        hypothesis="An adversary is using WMI for remote code execution across the network",
        rationale="WMI provides legitimate remote execution capability that attackers abuse for lateral movement and persistence",
        data_sources=["WMI Trace Logs", "Process Creation Logs", "Network Connection Logs"],
        indicators=["wmic.exe process call create", "WMI event subscriptions", "wmiprvse.exe child processes"],
        hunt_steps=["Search for wmic.exe with process creation commands", "Query WMI event subscription creation", "Look for wmiprvse.exe spawning unusual child processes"],
    ),
    # Persistence
    HypothesisTemplate(
        id="HYP-PE-001",
        tactic="persistence",
        tactic_id="TA0003",
        technique_id="T1053.005",
        technique_name="Scheduled Task/Job",
        hypothesis="An adversary created scheduled tasks for persistent execution on compromised hosts",
        rationale="Scheduled tasks provide reliable persistence that survives reboots; unexpected tasks from non-admin tools indicate compromise",
        data_sources=["Windows Event Log 4698", "Task Scheduler Operational Log", "Sysmon Event ID 1"],
        indicators=["Tasks created via schtasks.exe", "Tasks with encoded commands", "Tasks running from temp directories"],
        hunt_steps=["Query Security log for Event ID 4698 (task creation)", "Search for tasks executing from unusual paths", "List tasks with Base64 encoded actions"],
    ),
    HypothesisTemplate(
        id="HYP-PE-002",
        tactic="persistence",
        tactic_id="TA0003",
        technique_id="T1547.001",
        technique_name="Registry Run Keys",
        hypothesis="An adversary modified registry run keys to maintain persistence across reboots",
        rationale="Run key modifications from non-installer processes suggest malicious persistence; monitoring registry changes catches this early",
        data_sources=["Sysmon Event ID 13", "Registry Auditing", "Endpoint Detection"],
        indicators=["HKLM/HKCU Run/RunOnce modifications", "Registry values pointing to temp folders", "Non-standard executable paths"],
        hunt_steps=["Monitor Sysmon Event ID 13 for Run key changes", "Filter for values pointing to temp or AppData paths", "Cross-reference modified keys with known legitimate software"],
    ),
    HypothesisTemplate(
        id="HYP-PE-003",
        tactic="persistence",
        tactic_id="TA0003",
        technique_id="T1543.003",
        technique_name="Windows Service",
        hypothesis="An adversary created or modified a Windows service to maintain persistent access",
        rationale="Service creation provides SYSTEM-level persistence; services created outside of normal change windows warrant investigation",
        data_sources=["System Event Log 7045", "Security Event Log 4697", "Sysmon Event ID 1"],
        indicators=["sc.exe create commands", "Services with unusual binary paths", "Services running from writable directories"],
        hunt_steps=["Query System log for Event ID 7045 (service installation)", "Look for services with binary paths in temp directories", "Identify services created outside maintenance windows"],
    ),
    # Privilege Escalation
    HypothesisTemplate(
        id="HYP-PR-001",
        tactic="privilege-escalation",
        tactic_id="TA0004",
        technique_id="T1548.002",
        technique_name="Bypass User Account Control",
        hypothesis="An adversary bypassed UAC to elevate privileges without prompting the user",
        rationale="UAC bypass allows silent privilege escalation; common techniques use COM object hijacking or fodhelper.exe abuse",
        data_sources=["Process Creation Logs", "Registry Monitoring", "Sysmon"],
        indicators=["fodhelper.exe abuse", "eventvwr.exe command hijack", "sdclt.exe auto-elevate"],
        hunt_steps=["Search for processes auto-elevated via known bypass binaries", "Monitor registry modifications to ms-settings or shell\\open\\command", "Look for high-integrity processes spawned from medium-integrity parents"],
    ),
    HypothesisTemplate(
        id="HYP-PR-002",
        tactic="privilege-escalation",
        tactic_id="TA0004",
        technique_id="T1055.001",
        technique_name="Process Injection: DLL Injection",
        hypothesis="An adversary injected malicious code into legitimate processes to escalate privileges",
        rationale="Process injection allows code execution in the context of a higher-privilege process; unusual DLL loads and cross-process access indicate injection",
        data_sources=["Sysmon Event ID 8/10", "DLL Load Events", "Memory Forensics"],
        indicators=["Cross-process handle access", "Unusual DLL loads in system processes", "WriteProcessMemory API calls"],
        hunt_steps=["Query Sysmon for Event ID 8 (CreateRemoteThread)", "Search for Event ID 10 with suspicious access masks", "Look for DLLs loaded from non-standard paths"],
    ),
    # Defense Evasion
    HypothesisTemplate(
        id="HYP-DE-001",
        tactic="defense-evasion",
        tactic_id="TA0005",
        technique_id="T1562.001",
        technique_name="Disable or Modify Tools",
        hypothesis="An adversary disabled security tools or logging to evade detection",
        rationale="Disabling security tools is a prerequisite for many attack chains; gaps in telemetry often indicate tampering",
        data_sources=["Windows Defender Logs", "Service Status Events", "Sysmon"],
        indicators=["Tamper Protection alerts", "Security service stop events", "Registry changes disabling security features"],
        hunt_steps=["Search for service stop events targeting security services", "Monitor for Windows Defender exclusion additions", "Look for AMSI bypass attempts in script logs"],
    ),
    HypothesisTemplate(
        id="HYP-DE-002",
        tactic="defense-evasion",
        tactic_id="TA0005",
        technique_id="T1070.001",
        technique_name="Indicator Removal: Clear Windows Event Logs",
        hypothesis="An adversary cleared event logs to destroy forensic evidence",
        rationale="Log clearing is a strong indicator of compromise; legitimate log clearing is rare and usually documented",
        data_sources=["Security Event Log 1102", "System Event Log 104", "Sysmon"],
        indicators=["Event ID 1102 (audit log cleared)", "wevtutil cl commands", "Clear-EventLog PowerShell cmdlet"],
        hunt_steps=["Search for Security Event ID 1102", "Query process creation for wevtutil.exe with cl argument", "Look for PowerShell Clear-EventLog usage"],
    ),
    HypothesisTemplate(
        id="HYP-DE-003",
        tactic="defense-evasion",
        tactic_id="TA0005",
        technique_id="T1036.005",
        technique_name="Masquerading: Match Legitimate Name",
        hypothesis="An adversary named malicious binaries to match legitimate system executables",
        rationale="Naming malware after system binaries helps evade casual inspection; hash and path comparison reveals fakes",
        data_sources=["Process Creation Logs", "File Hash Monitoring", "Sysmon"],
        indicators=["System binary names from non-system paths", "Hash mismatches for known binary names", "Executables in user-writable directories with system names"],
        hunt_steps=["Search for svchost.exe, csrss.exe, or lsass.exe running from non-system32 paths", "Compare file hashes against known-good baselines", "Look for executables in temp/AppData with system binary names"],
    ),
    # Credential Access
    HypothesisTemplate(
        id="HYP-CA-001",
        tactic="credential-access",
        tactic_id="TA0006",
        technique_id="T1003.001",
        technique_name="LSASS Memory",
        hypothesis="An adversary dumped LSASS process memory to extract credentials",
        rationale="LSASS memory contains plaintext passwords and hashes; access to this process from non-security tools is highly suspicious",
        data_sources=["Sysmon Event ID 10", "Windows Defender", "LSASS Protection Logs"],
        indicators=["Sysmon Event ID 10 targeting lsass.exe", "procdump.exe or comsvcs.dll access to LSASS", "MiniDumpWriteDump API calls"],
        hunt_steps=["Query Sysmon Event ID 10 for TargetImage containing lsass.exe", "Filter out known legitimate callers (AV, EDR)", "Search for procdump, taskmgr, or comsvcs.dll access patterns"],
    ),
    HypothesisTemplate(
        id="HYP-CA-002",
        tactic="credential-access",
        tactic_id="TA0006",
        technique_id="T1558.003",
        technique_name="Kerberoasting",
        hypothesis="An adversary requested Kerberos service tickets to crack service account passwords offline",
        rationale="Kerberoasting targets service accounts with SPNs; a spike in TGS requests from a single host indicates an attack",
        data_sources=["Security Event Log 4769", "Kerberos Ticket Logs", "Network Traffic"],
        indicators=["Multiple TGS requests from single host", "RC4 encryption type requests", "Requests targeting multiple SPNs"],
        hunt_steps=["Query Security Event ID 4769 for Ticket Encryption Type 0x17 (RC4)", "Group TGS requests by source host and look for spikes", "Identify service accounts targeted across multiple requests"],
    ),
    # Discovery
    HypothesisTemplate(
        id="HYP-DI-001",
        tactic="discovery",
        tactic_id="TA0007",
        technique_id="T1087.002",
        technique_name="Domain Account Discovery",
        hypothesis="An adversary enumerated domain accounts to identify high-value targets for lateral movement",
        rationale="Domain enumeration is a key step between initial access and lateral movement; rapid net user queries from non-admin tools indicate recon",
        data_sources=["Process Creation Logs", "LDAP Query Logs", "Active Directory Audit Logs"],
        indicators=["net user /domain commands", "LDAP queries for all users", "BloodHound or SharpHound execution"],
        hunt_steps=["Search for net.exe with /domain switches", "Query LDAP logs for broad user enumeration queries", "Look for SharpHound or ADFind execution"],
    ),
    HypothesisTemplate(
        id="HYP-DI-002",
        tactic="discovery",
        tactic_id="TA0007",
        technique_id="T1018",
        technique_name="Remote System Discovery",
        hypothesis="An adversary scanned for remote systems to identify lateral movement targets",
        rationale="Network scanning from workstations is unusual; ping sweeps and port scans indicate an adversary mapping the network",
        data_sources=["Network Flow Data", "Process Creation Logs", "Firewall Logs"],
        indicators=["Ping sweep patterns", "Port scan activity", "net view or nltest commands"],
        hunt_steps=["Search for rapid ICMP echo requests from a single host", "Look for sequential port connection attempts", "Query for net view or nltest /dclist usage"],
    ),
    # Lateral Movement
    HypothesisTemplate(
        id="HYP-LM-001",
        tactic="lateral-movement",
        tactic_id="TA0008",
        technique_id="T1021.001",
        technique_name="Remote Desktop Protocol",
        hypothesis="An adversary used RDP for lateral movement between internal hosts",
        rationale="RDP from server-to-server or workstation-to-workstation is unusual; unexpected RDP sessions indicate lateral movement",
        data_sources=["Security Event Log 4624/4625", "RDP Session Logs", "Network Flow Data"],
        indicators=["Logon Type 10 from unusual sources", "RDP connections between servers", "RDP sessions outside business hours"],
        hunt_steps=["Query Security Event ID 4624 for Logon Type 10", "Filter for source IPs that are not known admin workstations", "Correlate with time-of-day patterns to identify anomalous sessions"],
    ),
    HypothesisTemplate(
        id="HYP-LM-002",
        tactic="lateral-movement",
        tactic_id="TA0008",
        technique_id="T1021.002",
        technique_name="SMB/Windows Admin Shares",
        hypothesis="An adversary used administrative shares (C$, ADMIN$) for lateral file transfer and execution",
        rationale="Admin share access from non-admin tools indicates lateral movement; file writes to ADMIN$ often precede remote service execution",
        data_sources=["Security Event Log 5140/5145", "Sysmon Event ID 3", "Network Flow Data"],
        indicators=["Access to C$ or ADMIN$ shares", "PsExec-style service creation", "File writes to remote admin shares"],
        hunt_steps=["Query Security Event ID 5140 for admin share access", "Search for Event ID 5145 with write access to hidden shares", "Correlate share access with subsequent service creation events"],
    ),
    HypothesisTemplate(
        id="HYP-LM-003",
        tactic="lateral-movement",
        tactic_id="TA0008",
        technique_id="T1021.006",
        technique_name="Windows Remote Management",
        hypothesis="An adversary used WinRM for remote command execution during lateral movement",
        rationale="WinRM provides encrypted remote execution; unexpected WinRM sessions from compromised accounts indicate lateral movement",
        data_sources=["WinRM Operational Logs", "Security Event Log 4624", "PowerShell Logs"],
        indicators=["wsmprovhost.exe child processes", "WinRM connections from non-admin hosts", "Enter-PSSession or Invoke-Command usage"],
        hunt_steps=["Search for wsmprovhost.exe process creation events", "Query for Logon Type 3 events correlated with WinRM ports", "Look for PowerShell remoting cmdlets in script block logs"],
    ),
    # Collection
    HypothesisTemplate(
        id="HYP-CO-001",
        tactic="collection",
        tactic_id="TA0009",
        technique_id="T1560.001",
        technique_name="Archive via Utility",
        hypothesis="An adversary compressed collected data for staging before exfiltration",
        rationale="Data compression before exfiltration is a common pattern; archive creation from unusual processes or in staging directories is suspicious",
        data_sources=["Process Creation Logs", "File Creation Events", "Sysmon"],
        indicators=["7z.exe or rar.exe from non-standard paths", "Archive creation in temp directories", "Large archive files created rapidly"],
        hunt_steps=["Search for 7z.exe, rar.exe, or zip operations from unusual parent processes", "Monitor for archive creation in temp or staging directories", "Look for password-protected archive creation"],
    ),
    # Command and Control
    HypothesisTemplate(
        id="HYP-CC-001",
        tactic="command-and-control",
        tactic_id="TA0011",
        technique_id="T1071.004",
        technique_name="DNS",
        hypothesis="An adversary established a DNS-based command and control channel using DNS tunneling",
        rationale="DNS tunneling encodes data in DNS queries to bypass firewall rules; high-volume DNS queries to a single domain indicate tunneling",
        data_sources=["DNS Query Logs", "Network Flow Data", "Passive DNS"],
        indicators=["High-entropy subdomain queries", "Excessive DNS queries to single domain", "TXT record queries with encoded data"],
        hunt_steps=["Calculate entropy of subdomain labels in DNS queries", "Identify domains receiving more than 100 queries per hour", "Search for TXT record queries with Base64-encoded content"],
    ),
    HypothesisTemplate(
        id="HYP-CC-002",
        tactic="command-and-control",
        tactic_id="TA0011",
        technique_id="T1573.001",
        technique_name="Encrypted Channel: Symmetric Cryptography",
        hypothesis="An adversary is using encrypted C2 channels that blend with normal HTTPS traffic",
        rationale="Encrypted C2 uses standard TLS to blend in; JA3/JA3S fingerprinting and certificate analysis can identify non-browser TLS clients",
        data_sources=["TLS/SSL Inspection Logs", "Network Flow Data", "Certificate Logs"],
        indicators=["JA3 hashes matching known C2 frameworks", "Self-signed certificates", "Unusual certificate issuers"],
        hunt_steps=["Compare JA3 hashes against known C2 framework fingerprints", "Search for connections using self-signed or recently issued certificates", "Look for HTTPS connections from non-browser processes"],
    ),
    HypothesisTemplate(
        id="HYP-CC-003",
        tactic="command-and-control",
        tactic_id="TA0011",
        technique_id="T1571",
        technique_name="Non-Standard Port",
        hypothesis="An adversary is communicating over non-standard ports to evade network monitoring",
        rationale="Using common protocols on uncommon ports can bypass port-based filtering; protocol-port mismatch analysis reveals this technique",
        data_sources=["Network Flow Data", "Firewall Logs", "IDS/IPS"],
        indicators=["HTTP traffic on non-80/443 ports", "High-volume connections on ephemeral ports", "Persistent connections on unusual ports"],
        hunt_steps=["Search for HTTP traffic on ports other than 80/443/8080", "Identify long-duration connections on uncommon ports", "Look for beaconing patterns on non-standard ports"],
    ),
    # Exfiltration
    HypothesisTemplate(
        id="HYP-EX-004",
        tactic="exfiltration",
        tactic_id="TA0010",
        technique_id="T1048.003",
        technique_name="Exfiltration Over Unencrypted Protocol",
        hypothesis="An adversary exfiltrated sensitive data over unencrypted channels such as FTP, HTTP, or DNS",
        rationale="Unencrypted exfiltration is detectable through content inspection; large outbound transfers over cleartext protocols warrant investigation",
        data_sources=["Network Flow Data", "DLP Logs", "Proxy Logs"],
        indicators=["Large FTP uploads", "HTTP POST with large body sizes", "DNS queries with encoded data payloads"],
        hunt_steps=["Search for outbound FTP connections from internal hosts", "Identify HTTP POST requests exceeding 1MB to external hosts", "Look for DNS queries with unusually long subdomain labels"],
    ),
    # Impact
    HypothesisTemplate(
        id="HYP-IM-001",
        tactic="impact",
        tactic_id="TA0040",
        technique_id="T1486",
        technique_name="Data Encrypted for Impact",
        hypothesis="An adversary deployed ransomware to encrypt files across network shares and local drives",
        rationale="Ransomware indicators appear before encryption completes; rapid file modification patterns and ransom note creation are early warnings",
        data_sources=["File System Monitoring", "Sysmon Event ID 11", "Volume Shadow Copy Logs"],
        indicators=["Mass file extension changes", "Ransom note creation", "Shadow copy deletion"],
        hunt_steps=["Monitor for rapid sequential file renames with new extensions", "Search for vssadmin delete shadows or wmic shadowcopy delete", "Look for ransom note files (README.txt, DECRYPT_FILES.html) creation"],
    ),
    HypothesisTemplate(
        id="HYP-IM-002",
        tactic="impact",
        tactic_id="TA0040",
        technique_id="T1490",
        technique_name="Inhibit System Recovery",
        hypothesis="An adversary disabled system recovery mechanisms to prevent restoration after encryption",
        rationale="Disabling recovery is a precursor to ransomware deployment; deleting shadow copies and disabling boot recovery are strong indicators",
        data_sources=["Process Creation Logs", "Volume Shadow Copy Logs", "Boot Configuration Logs"],
        indicators=["vssadmin delete shadows", "bcdedit /set recoveryenabled no", "wbadmin delete catalog"],
        hunt_steps=["Search for vssadmin.exe with delete shadows arguments", "Look for bcdedit.exe modifying recovery settings", "Query for wbadmin.exe catalog deletion commands"],
    ),
    # Additional Persistence
    HypothesisTemplate(
        id="HYP-PE-004",
        tactic="persistence",
        tactic_id="TA0003",
        technique_id="T1546.003",
        technique_name="WMI Event Subscription",
        hypothesis="An adversary created WMI event subscriptions for fileless persistence",
        rationale="WMI event subscriptions survive reboots and do not leave files on disk; they are difficult to detect without specific monitoring",
        data_sources=["WMI Trace Logs", "Sysmon Event ID 19/20/21", "PowerShell Logs"],
        indicators=["WMI event consumer creation", "__EventFilter binding", "ActiveScriptEventConsumer or CommandLineEventConsumer"],
        hunt_steps=["Query Sysmon Event IDs 19, 20, 21 for WMI activity", "Search for WMI event subscriptions via PowerShell Get-WMIObject", "Look for wmiprvse.exe spawning unusual child processes"],
    ),
    # Additional Credential Access
    HypothesisTemplate(
        id="HYP-CA-003",
        tactic="credential-access",
        tactic_id="TA0006",
        technique_id="T1552.001",
        technique_name="Credentials in Files",
        hypothesis="An adversary searched local files and configuration stores for hardcoded credentials",
        rationale="Credentials stored in scripts, config files, and documentation are low-hanging fruit for attackers; file access patterns reveal this activity",
        data_sources=["File Access Auditing", "Process Creation Logs", "Sysmon Event ID 1"],
        indicators=["findstr or grep for password patterns", "Access to web.config or appsettings.json", "Reading .env or .ini files in deployment directories"],
        hunt_steps=["Search for findstr.exe or Select-String with password-related patterns", "Monitor file access to known configuration file paths", "Look for bulk file reading in deployment or script directories"],
    ),
    # Additional Defense Evasion
    HypothesisTemplate(
        id="HYP-DE-004",
        tactic="defense-evasion",
        tactic_id="TA0005",
        technique_id="T1027",
        technique_name="Obfuscated Files or Information",
        hypothesis="An adversary used obfuscation techniques to evade signature-based detection",
        rationale="Obfuscation makes static analysis and pattern matching ineffective; high-entropy content and encoding patterns indicate obfuscated payloads",
        data_sources=["Script Block Logging", "File Creation Events", "Sysmon Event ID 11"],
        indicators=["Base64 encoded script blocks", "Character array concatenation in scripts", "High-entropy strings in process command lines"],
        hunt_steps=["Search PowerShell Script Block Logs for Base64 patterns", "Look for command lines with character code conversions ([char] arrays)", "Identify files with unusually high Shannon entropy in temp directories"],
    ),
]


def get_templates_by_tactic(tactic: str) -> list[HypothesisTemplate]:
    """Filter templates by ATT&CK tactic."""
    tactic_lower = tactic.lower().replace(" ", "-").replace("_", "-")
    return [t for t in HYPOTHESIS_TEMPLATES if t.tactic == tactic_lower]


def get_template_by_technique(technique_id: str) -> HypothesisTemplate | None:
    """Get template for a specific technique ID."""
    for t in HYPOTHESIS_TEMPLATES:
        if t.technique_id == technique_id:
            return t
    return None


def list_all_tactics() -> list[str]:
    """Get unique tactic names from templates."""
    return sorted(set(t.tactic for t in HYPOTHESIS_TEMPLATES))
