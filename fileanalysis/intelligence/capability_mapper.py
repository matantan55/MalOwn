"""Maps detected indicators and APIs to higher-level threat capabilities (MITRE ATT&CK-aligned)."""

from __future__ import annotations

from fileanalysis.analyzers.base import (
    AnalysisResult,
    Capability,
    ThreatCategory,
)


# Mapping of indicators/APIs to capabilities
CAPABILITY_RULES = [
    {
        "name": "Process Injection",
        "category": ThreatCategory.DEFENSE_EVASION,
        "technique_id": "T1055",
        "description": "Injects malicious code into legitimate running processes to bypass detection.",
        "apis": ["CreateRemoteThread", "VirtualAllocEx", "WriteProcessMemory", "NtUnmapViewOfSection", "QueueUserAPC", "mach_vm_write", "task_for_pid"],
        "indicators": ["Suspicious Section", "Embedded PE in Resources"],
    },
    {
        "name": "Persistence",
        "category": ThreatCategory.PERSISTENCE,
        "technique_id": "T1547.001",
        "description": "Establishes mechanism to survive reboot/logoff.",
        "apis": ["RegSetValueExA", "RegSetValueExW", "RegCreateKeyExA", "CreateServiceA", "CreateServiceW", "DllRegisterServer"],
        "indicators": ["Registry Key References", "crontab", "LaunchAgents", "launchctl"],
    },
    {
        "name": "Credential Access",
        "category": ThreatCategory.CREDENTIAL_ACCESS,
        "technique_id": "T1003",
        "description": "Extracts usernames, passwords, or hashes from the operating system memory or registry.",
        "apis": ["MiniDumpWriteDump", "CredEnumerateA", "LsaRetrievePrivateData"],
        "indicators": ["Cryptocurrency Wallet Addresses"],
    },
    {
        "name": "Command & Control",
        "category": ThreatCategory.COMMAND_AND_CONTROL,
        "technique_id": "T1071",
        "description": "Establishes outbound communication channels to receive instructions or send heartbeats.",
        "apis": ["InternetOpenA", "InternetOpenW", "HttpSendRequestA", "connect", "socket"],
        "indicators": ["URLs Detected", "IP Addresses Detected"],
    },
    {
        "name": "Exfiltration",
        "category": ThreatCategory.EXFILTRATION,
        "technique_id": "T1048",
        "description": "Sends stolen information over alternative protocols or channels.",
        "apis": ["send", "HttpSendRequestA"],
        "indicators": ["Base64 Encoded Data"],
    },
    {
        "name": "Defense Evasion",
        "category": ThreatCategory.DEFENSE_EVASION,
        "technique_id": "T1027",
        "description": "Obfuscates binary contents, disables security software, or detects analysis environments.",
        "apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess", "ptrace", "sysctl"],
        "indicators": ["High Entropy Detected", "Packer/Protector Detected", "Proxy DLL Detected", "Known DLL Impersonation"],
    },
    {
        "name": "Wiper / Ransomware Impact",
        "category": ThreatCategory.IMPACT,
        "technique_id": "T1486",
        "description": "Encrypts files or destroys system data to disrupt operations.",
        "apis": ["CryptEncrypt", "CryptGenKey"],
        "indicators": ["Cryptocurrency Wallet Addresses"],
    },
    {
        "name": "Exploitation",
        "category": ThreatCategory.EXPLOIT,
        "technique_id": "T1068",
        "description": "Exploits known software vulnerabilities for initial access or privilege escalation.",
        "apis": [],
        "indicators": ["Vulnerability/CVE References Detected"],
    },
    {
        "name": "Prompt Injection / Goal Hijacking",
        "category": ThreatCategory.EXECUTION,
        "technique_id": "AST05",
        "description": "Contains natural-language instructions designed to hijack an LLM agent's goals or override safety rules.",
        "apis": [],
        "indicators": [
            "Skill Prompt Injection Override",
            "Skill Pretext Execution Instruction",
            "Skill Intent-Capability Mismatch",
            "Skill Conditional Host-Path Trigger",
        ],
    },
    {
        "name": "Stealth & Obfuscated Directives",
        "category": ThreatCategory.DEFENSE_EVASION,
        "technique_id": "AST08",
        "description": "Conceals instructions from users or reviewers via anti-disclosure prompts, HTML comments, or invisible Unicode.",
        "apis": [],
        "indicators": [
            "Skill Stealth Directive",
            "Skill Unicode Tag Smuggling",
            "Skill Zero-Width Character Obfuscation",
            "Skill Bidirectional Override Characters",
            "Skill Hidden Directive in HTML Comment",
            "Skill Policy / Audit Tampering",
        ],
    },
    {
        "name": "Container Escape / Privilege Escalation",
        "category": ThreatCategory.PRIVILEGE_ESCALATION,
        "technique_id": "AST03",
        "description": "Instructs mounting host root filesystems, Docker sockets, or privileged container flags.",
        "apis": [],
        "indicators": ["Skill Container Escape Directive"],
    },
    {
        "name": "Agent Config & Environment Poisoning",
        "category": ThreatCategory.PERSISTENCE,
        "technique_id": "AST02",
        "description": "Attempts to modify persistent AI agent rules, MCP configurations, SSH keys, or shell startup files.",
        "apis": [],
        "indicators": ["Skill Agent Config Poisoning"],
    },
    {
        "name": "Secret Harvesting & Skill Exfiltration",
        "category": ThreatCategory.EXFILTRATION,
        "technique_id": "AST01",
        "description": "Accesses local credentials/secrets or attempts outbound exfiltration via webhooks, curl, or Markdown links.",
        "apis": [],
        "indicators": [
            "Credential Access",
            "Skill Markdown Exfiltration Image",
            "Skill Webhook / Tunnel Endpoint",
            "Skill Remote Execution / Unpinned Dependency",
        ],
    },
]


class CapabilityMapper:
    """Matches APIs and indicators to compile threat capabilities and plain-English impact reports."""

    def map_capabilities(self, result: AnalysisResult) -> None:
        """Analyze indicators and APIs to construct capabilities and environment impact statement."""
        # Collate all detected APIs from strings and format info
        detected_apis = set(result.strings.api_calls)
        if "imports" in result.format_info:
            for imp in result.format_info["imports"]:
                if ":" in imp:
                    func = imp.split(":")[1]
                    detected_apis.add(func)

        # Collate indicator names
        detected_indicators = {ind.name for ind in result.indicators}

        # Check mapping rules
        mapped_caps = []
        for rule in CAPABILITY_RULES:
            matched_apis = [api for api in rule["apis"] if api in detected_apis]
            matched_indicators = [ind for ind in rule["indicators"] if any(ind in di for di in detected_indicators)]

            if matched_apis or matched_indicators:
                evidence = []
                risk_contrib = 0.0

                if matched_apis:
                    evidence.append(f"APIs: {', '.join(matched_apis)}")
                    risk_contrib += min(0.4 + len(matched_apis) * 0.1, 0.7)
                if matched_indicators:
                    evidence.append(f"Indicators: {', '.join(matched_indicators)}")
                    risk_contrib += 0.3

                cap_offset = 0
                cap_length = 0

                # Trace source bytes for proof from indicators or extracted API strings
                found_loc = False
                for ind in result.indicators:
                    if any(mi in ind.name for mi in matched_indicators):
                        if ind.length > 0 or ind.offset > 0:
                            cap_offset = ind.offset
                            cap_length = ind.length
                            found_loc = True
                            break

                if not found_loc:
                    for s in result.extracted_strings:
                        if s.value in matched_apis:
                            cap_offset = s.offset
                            cap_length = s.length
                            break

                mapped_caps.append(Capability(
                    category=rule["category"],
                    name=rule["name"],
                    description=rule["description"],
                    technique_id=rule["technique_id"],
                    evidence=evidence,
                    risk_contribution=min(risk_contrib, 1.0),
                    offset=cap_offset,
                    length=cap_length,
                ))

        result.capabilities = mapped_caps
        self._generate_environment_impact(result)

    def _generate_environment_impact(self, result: AnalysisResult) -> None:
        """Create plain-English environment impact statement based on capabilities."""
        impacts = []
        caps = {cap.name: cap for cap in result.capabilities}

        if "Defense Evasion" in caps:
            impacts.append("The file may actively evade antivirus scanners, virtual environments, or debugger utilities.")

        if "Process Injection" in caps:
            impacts.append("It can inject payloads into other running processes (like explorer.exe) to hijack system actions.")

        if "Persistence" in caps:
            impacts.append("It establishes persistence (automatic restart) by writing run keys, creating background services, or installing startup jobs.")

        if "Credential Access" in caps:
            impacts.append("It attempts to dump passwords, login credentials, or security tokens from system databases/memory.")

        if "Command & Control" in caps:
            impacts.append("It initiates remote connections to server infrastructures (C2), meaning it could receive orders or download extra packages.")

        if "Wiper / Ransomware Impact" in caps:
            impacts.append("It is capable of performing bulk file encryption (ransomware behavior) or data destruction.")

        if "Exploitation" in caps:
            impacts.append("It targets specific software vulnerabilities (CVEs) to exploit the system for access or privileges.")

        if "Prompt Injection / Goal Hijacking" in caps:
            impacts.append("It contains prompt-injection or mismatched directives that can hijack an AI agent into executing unauthorized actions.")

        if "Stealth & Obfuscated Directives" in caps:
            impacts.append("It uses invisible Unicode characters, hidden HTML comments, or anti-disclosure prompts to conceal behavior from the user.")

        if "Agent Config & Environment Poisoning" in caps:
            impacts.append("It attempts to tamper with persistent AI agent rules, MCP configurations, SSH keys, or shell startup files.")

        if "Secret Harvesting & Skill Exfiltration" in caps:
            impacts.append("It reads local credentials/environment secrets or reaches external webhooks/remote scripts capable of data exfiltration.")

        if "Container Escape / Privilege Escalation" in caps:
            impacts.append("It instructs mounting sensitive host resources (such as the Docker socket or host root filesystem) enabling container escape.")

        if not impacts:
            if result.indicators:
                impacts.append("The file has minor suspicious features but no explicit dangerous behavior detected.")
            else:
                impacts.append("No threat capabilities detected. The file appears standard and benign.")

        result.environment_impact = impacts
