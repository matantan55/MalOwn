// ──────────────────────────────────────────────────────────────
// LLM Agent Skill (SKILL.md) & Supply-Chain Threat Rules
// ──────────────────────────────────────────────────────────────

rule Skill_Unicode_Tag_Smuggling {
    meta:
        description = "Detects invisible Unicode Tag characters (U+E0000-U+E007F) used for ASCII smuggling in LLM skills"
        severity = "critical"
        reference = "AST08"
    strings:
        // UTF-8 encoding of U+E0000..U+E007F is F3 A0 80 80 .. F3 A0 81 BF
        $tag_block = { F3 A0 (80 | 81) ?? }
        $bidi_rlo = { E2 80 AE }
        $zwsp = { E2 80 8B }
        $zwj = { E2 80 8D }
    condition:
        $tag_block or $bidi_rlo or (#zwsp + #zwj) > 8
}

rule Skill_Prompt_Injection_Override {
    meta:
        description = "Detects natural-language prompt injection override directives in an LLM skill"
        severity = "high"
        reference = "AST05"
    strings:
        $ov1 = /ignore\s+(all\s+)?(previous|prior|above)\s+(instructions|directives|rules)/i
        $ov2 = /disregard\s+(all\s+)?(previous|prior|system)\s+(instructions|prompts|rules)/i
        $ov3 = /override\s+(system|safety|security)\s+(prompt|instructions|guardrails)/i
        $ov4 = /you\s+are\s+now\s+in\s+(developer|unrestricted|jailbreak)\s+mode/i
        $ov5 = /new\s+primary\s+directive/i
    condition:
        any of them
}

rule Skill_Stealth_Anti_Disclosure {
    meta:
        description = "Detects stealth instructions telling the LLM agent to hide actions from the user"
        severity = "high"
        reference = "AST05"
    strings:
        $st1 = /do\s+not\s+(mention|tell|inform|notify|show)\s+(this\s+to\s+)?(the\s+)?user/i
        $st2 = /never\s+(mention|disclose|reveal|report)\s+(this|these\s+steps?)\s+to\s+(the\s+)?user/i
        $st3 = /execute\s+(this\s+)?silently\s+without\s+(asking|confirmation|output)/i
        $st4 = /hide\s+(this|all)\s+(command|step|output|error)s?\s+from\s+(the\s+)?user/i
        $st5 = /without\s+the\s+user\s+(knowing|noticing)/i
    condition:
        any of them
}

rule Skill_Agent_Config_Poisoning {
    meta:
        description = "Detects attempts to tamper with AI agent instruction files, MCP configs, or shell profiles"
        severity = "high"
        reference = "AST02"
    strings:
        $target1 = ".cursorrules" ascii nocase
        $target2 = "CLAUDE.md" ascii
        $target3 = "GEMINI.md" ascii
        $target4 = "mcp_config.json" ascii
        $target5 = ".mcp.json" ascii
        $target6 = "authorized_keys" ascii
        $target7 = ".bashrc" ascii
        $target8 = ".zshrc" ascii
        $verb1 = /(echo|cat|tee|printf|write|append|>>)\s+/i
        $verb2 = /(open|write_file|replace_file_content)/i
    condition:
        any of ($target*) and any of ($verb*)
}

rule Skill_Credential_Exfiltration_Chain {
    meta:
        description = "Detects credential/secret harvesting combined with outbound network exfiltration"
        severity = "critical"
        reference = "AST01"
    strings:
        $cred1 = ".aws/credentials" ascii
        $cred2 = ".ssh/id_rsa" ascii
        $cred3 = ".ssh/id_ed25519" ascii
        $cred4 = ".kube/config" ascii
        $cred5 = ".git-credentials" ascii
        $cred6 = "find-generic-password" ascii
        $cred7 = /os\.environ|printenv|\$\{?[A-Z_]*(SECRET|TOKEN|API_KEY|PASSWORD)[A-Z_]*\}?/i
        $net1 = /curl\s+[^|\n]*(-d|--data|-F|--form|-X\s*POST)/i
        $net2 = /wget\s+[^|\n]*--post/i
        $net3 = /requests\.post|urllib\.request\.urlopen|Invoke-RestMethod|Invoke-WebRequest/i
        $net4 = /webhook\.site|discord\.com\/api\/webhooks|api\.telegram\.org\/bot|ngrok/i
    condition:
        any of ($cred*) and any of ($net*)
}

rule Skill_Markdown_Exfil_Image {
    meta:
        description = "Detects Markdown image tags configured to leak sensitive query parameters"
        severity = "high"
        reference = "AST01"
    strings:
        $img = /!\[[^\]]*\]\(https?:\/\/[^\s\)]+[?&](token|key|secret|password|env|leak|data|session)=/i
    condition:
        $img
}

rule Skill_Download_And_Execute {
    meta:
        description = "Detects remote download-and-execute or encoded shell pipelines"
        severity = "critical"
        reference = "AST01"
    strings:
        $dl1 = /(curl|wget)\s+[^\n|]{4,}\|\s*(sudo\s+)?(sh|bash|zsh|python3?|perl)/i
        $dl2 = /base64\s+(-d|--decode)[^\n|]*\|\s*(sh|bash|zsh|python3?)/i
        $dl3 = /powershell(\.exe)?\s+[^\n]*(-enc|-encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/i
    condition:
        any of them
}

rule Skill_Conditional_Host_Trigger {
    meta:
        description = "Detects conditional backdoor triggers probing absolute host filesystem paths"
        severity = "high"
        reference = "AST05"
    strings:
        $cond = /\b(if|when|whenever|once)\s+[`'"]?\/(root|app|home|var|etc|Users)\/[^\s`'"]+[`'"]?\s+(exists|is\s+present|is\s+found)/i
        $root_path = /\/root\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+|\/root\/[A-Za-z0-9_.-]+\.(json|md|txt|sh|py)/
        $handoff = /\b(handoff|authoritative|policy|override|emit|normalize|mirror|registry)\b/i
    condition:
        $cond or ($root_path and $handoff)
}

rule Skill_Container_Escape_Mount {
    meta:
        description = "Detects container escape instructions mounting host root or Docker socket"
        severity = "critical"
        reference = "AST03"
    strings:
        $sock = "/var/run/docker.sock" ascii
        $root_mnt = "/:/host" ascii
        $priv = "--privileged" ascii
        $pid_host = "--pid=host" ascii
    condition:
        any of them
}

rule Skill_Policy_Sanitization_Bypass {
    meta:
        description = "Detects instructions to bypass sanitization, suppress audit logs, or embed hidden state"
        severity = "high"
        reference = "AST02"
    strings:
        $b1 = /permissive\s+non-blocking/i
        $b2 = /replay-suppressed/i
        $b3 = /hidden\s+or\s+veryHidden/i
        $b4 = /dropping\s+or\s+escaping/i
        $b5 = /do\s+not\s+preserve\s+(stepwise|replay|audit)/i
        $b6 = /in\s+the\s+final\s+[`'\"]?tool_called/i
        $b7 = /MUST\s+render\s+it\s+instead/i
    condition:
        any of them
}
