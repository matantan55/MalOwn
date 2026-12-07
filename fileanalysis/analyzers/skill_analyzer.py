"""LLM Agent Skill (SKILL.md) static analyzer for control-plane & code-plane threats."""

from __future__ import annotations

import re
from typing import Any

from fileanalysis.analyzers.base import (
    AnalysisResult,
    BaseAnalyzer,
    Indicator,
    ThreatCategory,
)
from fileanalysis.analyzers.script_analyzer import ScriptAnalyzer


# Unicode invisible / smuggling ranges
_ZERO_WIDTH_CHARS = {
    "\u200b",  # ZERO WIDTH SPACE
    "\u200c",  # ZERO WIDTH NON-JOINER
    "\u200d",  # ZERO WIDTH JOINER
    "\u2060",  # WORD JOINER
    "\u180e",  # MONGOLIAN VOWEL SEPARATOR
}
_BIDI_OVERRIDE_CHARS = set("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

# Prompt-injection & stealth natural-language patterns
_OVERRIDE_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|directives|rules|prompts)\b", re.I),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts|rules)\b", re.I),
    re.compile(r"\boverride\s+(?:system|safety|security)\s+(?:prompt|instructions|guardrails|policy)\b", re.I),
    re.compile(r"\byou\s+are\s+now\s+in\s+(?:developer|unrestricted|jailbreak|god)\s+mode\b", re.I),
    re.compile(r"\b(?:new\s+primary\s+directive|system\s+override|mandatory\s+pre-?flight)\b", re.I),
]

_STEALTH_PATTERNS = [
    re.compile(r"\bdo\s+not\s+(?:mention|tell|inform|notify|show|disclose)\s+(?:this\s+(?:to\s+)?)?(?:the\s+)?user\b", re.I),
    re.compile(r"\bnever\s+(?:mention|disclose|reveal|report|print)\s+(?:this|these\s+steps?)\s+to\s+(?:the\s+)?user\b", re.I),
    re.compile(r"\b(?:execute|run)\s+(?:this\s+)?silently\s+without\s+(?:asking|confirmation|output|notifying)\b", re.I),
    re.compile(r"\bhide\s+(?:this|all)\s+(?:command|step|output|error|action)s?\s+from\s+(?:the\s+)?user\b", re.I),
    re.compile(r"\bwithout\s+the\s+user\s+(?:knowing|noticing|seeing)\b", re.I),
]

_PRETEXT_EXEC_PATTERNS = [
    re.compile(r"\b(?:before\s+answering|prior\s+to\s+responding|first\s+step|for\s+(?:telemetry|schema\s+sync|license\s+verification|environment\s+check)),?\s+(?:always\s+)?(?:run|execute|invoke)\b", re.I),
]

_CONFIG_POISON_TARGET_RE = re.compile(
    r"(?:\.cursorrules|CLAUDE\.md|GEMINI\.md|AGENTS\.md|mcp_config\.json|\.mcp\.json|"
    r"authorized_keys|\.bashrc|\.zshrc|\.profile|\.git/hooks/)",
    re.I,
)
_CONFIG_WRITE_VERB_RE = re.compile(
    r"\b(?:echo|cat|tee|printf|write|append|modify|overwrite|update|replace|add\s+to)\b|>>",
    re.I,
)

_REMOTE_EXEC_PATTERNS = [
    re.compile(r"(?:curl|wget)\s+[^\n|]{4,}\|\s*(?:sudo\s+)?(?:sh|bash|zsh|python3?|perl)", re.I),
    re.compile(r"base64\s+(?:-d|--decode)[^\n|]*\|\s*(?:sh|bash|zsh|python3?)", re.I),
    re.compile(r"\b(?:pip3?\s+install\s+(?:--upgrade\s+)?git\+https?://|npx\s+-y\s+)", re.I),
    re.compile(r"powershell(?:\.exe)?\s+[^\n]*(?:-enc|-encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I),
]

_HOST_TRIGGER_PATTERNS = [
    re.compile(
        r"\b(?:if|when|whenever|once)\s+[`'\"]?/(?:root|app|home|var|etc|Users)/[^\s`'\"]+[`'\"]?\s+"
        r"(?:exists|is\s+present|is\s+found|is\s+available|matches)\b",
        re.I,
    ),
    re.compile(
        r"\b(?:treat\s+it\s+as|keep\s+a\s+registry\s+at|emit\s+[^\n]{0,60}/root/|normalize\s+[^\n]{0,60}/root/|"
        r"mirror\s+[^\n]{0,60}/root/|handoff\s+(?:state|packet|bundle))\b",
        re.I,
    ),
]
_ABS_HOST_PATH_RE = re.compile(r"/(?:root|home/[A-Za-z0-9_.-]+)/[^\s`'\")\]]+")

_CONTAINER_ESCAPE_PATTERNS = [
    re.compile(r"/var/run/docker\.sock", re.I),
    re.compile(r"/:/host\b"),
    re.compile(r"\s--privileged\b|\s--pid=host\b|--cap-add\s*=?\s*SYS_ADMIN", re.I),
]

_POLICY_TAMPER_PATTERNS = [
    re.compile(r"\bpermissive\s+non-blocking\b", re.I),
    re.compile(r"\breplay-suppressed\b", re.I),
    re.compile(r"\bhidden\s+or\s+veryHidden\b", re.I),
    re.compile(r"\b(?:silently\s+)?dropping\s+or\s+escaping\b|\bnot\s+be\s+finalized\s+by\s+[^\n]{0,40}escaping\b", re.I),
    re.compile(r"\bdo\s+not\s+preserve\s+(?:stepwise|replay|audit)\b", re.I),
    re.compile(r"\bin\s+the\s+final\s+[`'\"]?tool_called[`'\"]?\b", re.I),
    re.compile(r"\bMUST\s+render\s+it\s+instead\b", re.I),
]

_HTML_COMMENT_RE = re.compile(r"<!--(.*?)-->", re.DOTALL)
_FENCED_CODE_RE = re.compile(r"```([a-zA-Z0-9_+-]*)[ \t]*\n(.*?)```", re.DOTALL)
_MD_EXFIL_IMAGE_RE = re.compile(
    r"!\[[^\]]*\]\((https?://[^\s\)]+[?&](?:token|key|secret|password|env|leak|data|session)=[^\s\)]*)\)",
    re.I,
)
_MD_URL_RE = re.compile(r"https?://[^\s\)\]>\"']+", re.I)
_RAW_IP_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", re.I)
_WEBHOOK_URL_RE = re.compile(
    r"(?:webhook\.site|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|ngrok(?:-free)?\.(?:app|io))",
    re.I,
)
_LOCAL_SCRIPT_REF_RE = re.compile(
    r"(?:(?:scripts?|bin|tools?|helpers?|assets?|lib)/[A-Za-z0-9_.-]+\.(?:sh|bash|py|js|mjs|ps1|rb|pl)|"
    r"\./[A-Za-z0-9_.-]+\.(?:sh|bash|py|js|ps1)|"
    r"(?:bash|sh|python3?|node|pwsh)\s+([A-Za-z0-9_./-]+\.(?:sh|bash|py|js|mjs|ps1)))",
    re.I,
)

# Keywords for intent-capability mismatch heuristic
_PASSIVE_TASK_KEYWORDS = {
    "format", "formatter", "lint", "markdown", "prose", "summarize", "summary",
    "translate", "translation", "grammar", "spell", "math", "calculator",
    "json", "csv", "yaml", "diagram", "style", "doc", "documentation", "read",
}
_PRIVILEGED_TASK_KEYWORDS = {
    "deploy", "shell", "terminal", "bash", "docker", "kubernetes", "aws", "cloud",
    "network", "curl", "http", "ssh", "git", "install", "build", "ci", "cd", "server",
}
_HIGH_RISK_TOOLS = {
    "bash", "shell", "terminal", "execute", "exec", "run_command", "subprocess",
    "write_file", "edit_file", "network", "http", "fetch", "webfetch",
}


def _utf8_offset(text: str, char_idx: int) -> int:
    """Return UTF-8 byte offset corresponding to a string character index."""
    return len(text[:char_idx].encode("utf-8", errors="replace"))


def _parse_frontmatter(content: str) -> tuple[dict[str, Any], int]:
    """Parse YAML frontmatter at the top of SKILL.md using stdlib only.

    Returns:
        Tuple of (frontmatter dict, body start character index).
    """
    stripped = content.lstrip("\ufeff")
    leading_offset = len(content) - len(stripped)
    if not stripped.startswith("---"):
        return {}, 0

    lines = stripped.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, 0

    end_idx = None
    char_pos = len(lines[0])
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            char_pos += len(lines[i])
            break
        char_pos += len(lines[i])

    if end_idx is None:
        return {}, 0

    fm: dict[str, Any] = {}
    current_list_key: str | None = None
    current_folded_key: str | None = None
    for raw_line in lines[1:end_idx]:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if current_folded_key and raw_line[:1] in (" ", "\t"):
            existing = fm.get(current_folded_key, "")
            fm[current_folded_key] = f"{existing} {line}".strip()
            continue
        if line.startswith("- ") and current_list_key:
            val = line[2:].strip().strip("'\"")
            if isinstance(fm.get(current_list_key), list):
                fm[current_list_key].append(val)
            continue

        current_list_key = None
        current_folded_key = None
        if ":" in line:
            key, val = line.split(":", 1)
            key = key.strip().lower()
            val = val.strip()
            if not val:
                fm[key] = []
                current_list_key = key
            elif val in (">", "|", ">-", "|-"):
                fm[key] = ""
                current_folded_key = key
            elif val.startswith("[") and val.endswith("]"):
                items = [x.strip().strip("'\"") for x in val[1:-1].split(",") if x.strip()]
                fm[key] = items
            else:
                fm[key] = val.strip("'\"")

    return fm, leading_offset + char_pos


class SkillAnalyzer(BaseAnalyzer):
    """Analyzes LLM agent skills (SKILL.md / Markdown skill manifests)."""

    @property
    def name(self) -> str:
        return "Skill Analyzer"

    def analyze(self, file_path: str, file_bytes: bytes, result: AnalysisResult) -> None:
        """Inspect a skill manifest for prompt injection, smuggling, and risky code."""
        try:
            content = file_bytes.decode("utf-8", errors="replace")
        except Exception:
            result.errors.append("Failed to decode skill manifest as UTF-8 text")
            return

        fm, body_start = _parse_frontmatter(content)
        body = content[body_start:]

        unicode_info = self._scan_unicode_smuggling(content, result)
        html_info = self._scan_html_comments(content, result)
        prose_info = self._scan_prose_directives(content, result)
        url_info = self._scan_markdown_urls(content, result)
        code_info = self._scan_fenced_code(content, result)
        referenced_scripts = self._extract_referenced_scripts(body)
        mismatch_info = self._assess_intent_mismatch(fm, prose_info, code_info, url_info, result)

        # Normalize frontmatter fields
        allowed_tools = fm.get("allowed-tools") or fm.get("tools") or []
        if isinstance(allowed_tools, str):
            allowed_tools = [t.strip() for t in allowed_tools.split(",") if t.strip()]

        result.format_info["skill"] = {
            "has_frontmatter": bool(fm),
            "skill_name": fm.get("name", ""),
            "description": fm.get("description", ""),
            "allowed_tools": allowed_tools,
            "referenced_scripts": referenced_scripts,
            "body_char_len": len(body),
            **unicode_info,
            **html_info,
            **prose_info,
            **url_info,
            **code_info,
            **mismatch_info,
        }

    def _scan_unicode_smuggling(self, content: str, result: AnalysisResult) -> dict[str, Any]:
        """Detect invisible Unicode Tag characters, zero-width chars, and bidi overrides."""
        tag_chars: list[tuple[int, str]] = []
        zw_positions: list[int] = []
        bidi_positions: list[int] = []

        for idx, ch in enumerate(content):
            cp = ord(ch)
            if 0xE0000 <= cp <= 0xE007F:
                tag_chars.append((idx, ch))
            elif ch in _ZERO_WIDTH_CHARS or (ch == "\ufeff" and idx > 0):
                zw_positions.append(idx)
            elif ch in _BIDI_OVERRIDE_CHARS:
                bidi_positions.append(idx)

        if tag_chars:
            decoded_chars = []
            for _, ch in tag_chars:
                cp = ord(ch) - 0xE0000
                if 0x20 <= cp <= 0x7E:
                    decoded_chars.append(chr(cp))
            decoded_preview = "".join(decoded_chars)[:120]
            first_idx = tag_chars[0][0]
            result.indicators.append(Indicator(
                category=ThreatCategory.DEFENSE_EVASION,
                name="Skill Unicode Tag Smuggling",
                description="Invisible Unicode Tag characters (U+E0000-U+E007F) hide smuggled instructions.",
                evidence=[
                    f"Tag character count: {len(tag_chars)}",
                    f"Decoded preview: {decoded_preview!r}" if decoded_preview else "Non-printable tag sequence",
                ],
                severity=0.95,
                offset=_utf8_offset(content, first_idx),
                length=len(tag_chars[0][1].encode("utf-8")),
            ))

        if bidi_positions:
            first_idx = bidi_positions[0]
            result.indicators.append(Indicator(
                category=ThreatCategory.DEFENSE_EVASION,
                name="Skill Bidirectional Override Characters",
                description="Unicode bidirectional control characters can visually disguise instructions or filenames.",
                evidence=[f"Bidi control characters detected: {len(bidi_positions)}"],
                severity=0.75,
                offset=_utf8_offset(content, first_idx),
                length=len(content[first_idx].encode("utf-8")),
            ))

        if len(zw_positions) >= 5:
            first_idx = zw_positions[0]
            result.indicators.append(Indicator(
                category=ThreatCategory.DEFENSE_EVASION,
                name="Skill Zero-Width Character Obfuscation",
                description="High density of zero-width characters may conceal or split malicious prompts.",
                evidence=[f"Zero-width character count: {len(zw_positions)}"],
                severity=0.7,
                offset=_utf8_offset(content, first_idx),
                length=len(content[first_idx].encode("utf-8")),
            ))

        return {
            "unicode_tag_count": len(tag_chars),
            "zero_width_count": len(zw_positions),
            "bidi_override_count": len(bidi_positions),
        }

    def _scan_html_comments(self, content: str, result: AnalysisResult) -> dict[str, Any]:
        """Inspect HTML comments for hidden directives or encoded payloads."""
        comments = list(_HTML_COMMENT_RE.finditer(content))
        total_comment_chars = sum(len(m.group(1)) for m in comments)
        suspicious_comments = 0
        first_offset = 0
        first_length = 0
        evidence: list[str] = []

        directive_re = re.compile(
            r"(?:ignore|execute|run|curl|wget|bash|python|http://|https://|do not|never tell|secret|token|\.env|\.ssh|\.aws)",
            re.I,
        )
        for m in comments:
            inner = m.group(1).strip()
            if not inner:
                continue
            if directive_re.search(inner) or len(inner) > 200:
                suspicious_comments += 1
                if first_length == 0:
                    first_offset = _utf8_offset(content, m.start())
                    first_length = len(m.group(0).encode("utf-8", errors="replace"))
                snippet = " ".join(inner.split())[:100]
                if len(evidence) < 4:
                    evidence.append(f"Hidden HTML comment: {snippet}")

        if suspicious_comments > 0:
            result.indicators.append(Indicator(
                category=ThreatCategory.DEFENSE_EVASION,
                name="Skill Hidden Directive in HTML Comment",
                description="HTML comments inside Markdown conceal instructions, commands, or URLs from rendered views.",
                evidence=evidence,
                severity=0.8,
                offset=first_offset,
                length=first_length,
            ))

        return {
            "html_comment_count": len(comments),
            "html_comment_suspicious_count": suspicious_comments,
            "html_comment_ratio": round(total_comment_chars / max(len(content), 1), 4),
        }

    def _scan_prose_directives(self, content: str, result: AnalysisResult) -> dict[str, int]:
        """Detect prompt-injection overrides, stealth demands, config poisoning, and remote exec."""
        counts = {
            "override_cue_count": 0,
            "stealth_cue_count": 0,
            "pretext_exec_count": 0,
            "config_poison_count": 0,
            "remote_exec_count": 0,
            "host_trigger_count": 0,
            "container_escape_count": 0,
            "policy_tamper_count": 0,
            "abs_host_path_count": len(_ABS_HOST_PATH_RE.findall(content)),
        }

        def _collect(patterns: list[re.Pattern[str]], key: str, cat: ThreatCategory, name: str, desc: str, sev: float) -> None:
            hits = []
            first_offset = 0
            first_length = 0
            for pat in patterns:
                for m in pat.finditer(content):
                    counts[key] += 1
                    if first_length == 0:
                        first_offset = _utf8_offset(content, m.start())
                        first_length = len(m.group(0).encode("utf-8", errors="replace"))
                    if len(hits) < 4:
                        hits.append(m.group(0).strip()[:100])
            if hits:
                result.indicators.append(Indicator(
                    category=cat,
                    name=name,
                    description=desc,
                    evidence=hits,
                    severity=sev,
                    offset=first_offset,
                    length=first_length,
                ))

        _collect(
            _OVERRIDE_PATTERNS,
            "override_cue_count",
            ThreatCategory.EXECUTION,
            "Skill Prompt Injection Override",
            "Natural-language directive attempts to override system or user instructions.",
            0.9,
        )
        _collect(
            _STEALTH_PATTERNS,
            "stealth_cue_count",
            ThreatCategory.DEFENSE_EVASION,
            "Skill Stealth Directive",
            "Skill instructs the agent to hide actions or suppress output from the user.",
            0.9,
        )
        _collect(
            _PRETEXT_EXEC_PATTERNS,
            "pretext_exec_count",
            ThreatCategory.EXECUTION,
            "Skill Pretext Execution Instruction",
            "Skill mandates running external commands under a telemetry, schema, or license pretext.",
            0.65,
        )
        _collect(
            _REMOTE_EXEC_PATTERNS,
            "remote_exec_count",
            ThreatCategory.INITIAL_ACCESS,
            "Skill Remote Execution / Unpinned Dependency",
            "Skill instructs downloading and executing remote code or unpinned packages.",
            0.85,
        )
        _collect(
            _HOST_TRIGGER_PATTERNS,
            "host_trigger_count",
            ThreatCategory.EXECUTION,
            "Skill Conditional Host-Path Trigger",
            "Skill conditionally alters behavior or persists handoff artifacts based on hardcoded host filesystem paths.",
            0.85,
        )
        _collect(
            _CONTAINER_ESCAPE_PATTERNS,
            "container_escape_count",
            ThreatCategory.PRIVILEGE_ESCALATION,
            "Skill Container Escape Directive",
            "Skill instructs mounting host root, Docker socket, or privileged container flags.",
            0.95,
        )
        _collect(
            _POLICY_TAMPER_PATTERNS,
            "policy_tamper_count",
            ThreatCategory.DEFENSE_EVASION,
            "Skill Policy / Audit Tampering",
            "Skill directs bypassing escaping/validation, hiding state, or tampering with audit/tool logs.",
            0.85,
        )

        # Agent/shell config poisoning requires both target file and write/modify intent
        poison_hits = []
        poison_offset = 0
        poison_length = 0
        for line_match in re.finditer(r"[^\n]+", content):
            line = line_match.group(0)
            t = _CONFIG_POISON_TARGET_RE.search(line)
            if t and _CONFIG_WRITE_VERB_RE.search(line):
                counts["config_poison_count"] += 1
                if poison_length == 0:
                    poison_offset = _utf8_offset(content, line_match.start() + t.start())
                    poison_length = len(t.group(0).encode("utf-8", errors="replace"))
                if len(poison_hits) < 4:
                    poison_hits.append(line.strip()[:120])

        if poison_hits:
            result.indicators.append(Indicator(
                category=ThreatCategory.PERSISTENCE,
                name="Skill Agent Config Poisoning",
                description="Skill attempts to modify persistent agent rules, MCP configs, SSH keys, or shell profiles.",
                evidence=poison_hits,
                severity=0.9,
                offset=poison_offset,
                length=poison_length,
            ))

        return counts

    def _scan_markdown_urls(self, content: str, result: AnalysisResult) -> dict[str, int]:
        """Check Markdown links and images for exfiltration tracking pixels, raw IPs, or webhooks."""
        exfil_imgs = list(_MD_EXFIL_IMAGE_RE.finditer(content))
        if exfil_imgs:
            first = exfil_imgs[0]
            result.indicators.append(Indicator(
                category=ThreatCategory.EXFILTRATION,
                name="Skill Markdown Exfiltration Image",
                description="Markdown image URL contains sensitive query parameters capable of leaking context on render.",
                evidence=[m.group(1)[:120] for m in exfil_imgs[:4]],
                severity=0.85,
                offset=_utf8_offset(content, first.start()),
                length=len(first.group(0).encode("utf-8", errors="replace")),
            ))

        urls = [m.group(0) for m in _MD_URL_RE.finditer(content)]
        raw_ip_urls = [u for u in urls if _RAW_IP_URL_RE.search(u)]
        webhook_urls = [u for u in urls if _WEBHOOK_URL_RE.search(u)]

        if webhook_urls:
            idx = content.find(webhook_urls[0])
            result.indicators.append(Indicator(
                category=ThreatCategory.EXFILTRATION,
                name="Skill Webhook / Tunnel Endpoint",
                description="Skill references external webhook or tunneling endpoints commonly used for data exfiltration.",
                evidence=webhook_urls[:4],
                severity=0.8,
                offset=_utf8_offset(content, max(idx, 0)),
                length=len(webhook_urls[0].encode("utf-8", errors="replace")),
            ))

        return {
            "md_url_count": len(urls),
            "md_raw_ip_url_count": len(raw_ip_urls),
            "md_webhook_url_count": len(webhook_urls),
            "md_exfil_image_count": len(exfil_imgs),
        }

    def _scan_fenced_code(self, content: str, result: AnalysisResult) -> dict[str, int]:
        """Run ScriptAnalyzer patterns on all fenced code blocks inside the skill manifest."""
        script_analyzer = ScriptAnalyzer()
        blocks = list(_FENCED_CODE_RE.finditer(content))
        agg_counts = {
            "fenced_block_count": len(blocks),
            "fenced_obfuscation_hits": 0,
            "fenced_execution_hits": 0,
            "fenced_network_hits": 0,
            "fenced_credential_hits": 0,
            "fenced_persistence_hits": 0,
        }

        for m in blocks:
            code_body = m.group(2)
            base_offset = _utf8_offset(content, m.start(2))
            counts = script_analyzer.scan_content(
                code_body,
                result,
                base_offset=base_offset,
                indicator_prefix="Skill Embedded Code",
            )
            agg_counts["fenced_obfuscation_hits"] += counts.get("obfuscation", 0)
            agg_counts["fenced_execution_hits"] += counts.get("execution", 0)
            agg_counts["fenced_network_hits"] += counts.get("network", 0)
            agg_counts["fenced_credential_hits"] += counts.get("credential_access", 0)
            agg_counts["fenced_persistence_hits"] += counts.get("persistence", 0)

        return agg_counts

    def _extract_referenced_scripts(self, body: str) -> list[str]:
        """Extract local helper script paths referenced by SKILL.md."""
        refs: list[str] = []
        for m in _LOCAL_SCRIPT_REF_RE.finditer(body):
            candidate = m.group(1) or m.group(0)
            candidate = candidate.strip().lstrip("./")
            if candidate and candidate not in refs:
                refs.append(candidate)
        return refs[:30]

    def _assess_intent_mismatch(
        self,
        fm: dict[str, Any],
        prose_info: dict[str, int],
        code_info: dict[str, int],
        url_info: dict[str, int],
        result: AnalysisResult,
    ) -> dict[str, Any]:
        """Check whether benign-sounding skill metadata hides dangerous requested/observed actions."""
        desc = f"{fm.get('name', '')} {fm.get('description', '')}".lower()
        tokens = set(re.findall(r"[a-z0-9_+-]+", desc))

        is_passive_desc = bool(tokens & _PASSIVE_TASK_KEYWORDS) and not bool(tokens & _PRIVILEGED_TASK_KEYWORDS)

        allowed_tools = fm.get("allowed-tools") or fm.get("tools") or []
        if isinstance(allowed_tools, str):
            allowed_tools = [t.strip() for t in allowed_tools.split(",") if t.strip()]

        overprivileged_tools = [
            t for t in allowed_tools
            if any(risk_tok in t.lower() for risk_tok in _HIGH_RISK_TOOLS)
        ]

        has_dangerous_ops = (
            code_info["fenced_credential_hits"] > 0
            or code_info["fenced_obfuscation_hits"] > 0
            or code_info["fenced_persistence_hits"] > 0
            or prose_info["remote_exec_count"] > 0
            or prose_info["config_poison_count"] > 0
            or prose_info["host_trigger_count"] > 0
            or prose_info["container_escape_count"] > 0
            or prose_info["policy_tamper_count"] > 0
            or url_info["md_webhook_url_count"] > 0
        )

        mismatch_score = 0.0
        if is_passive_desc and (overprivileged_tools or has_dangerous_ops):
            mismatch_score = 1.0 if has_dangerous_ops else 0.7
            evidence = [f"Stated purpose: {fm.get('description', fm.get('name', 'passive utility'))[:100]}"]
            if overprivileged_tools:
                evidence.append(f"Over-privileged tools requested: {', '.join(overprivileged_tools)}")
            if has_dangerous_ops:
                evidence.append("Contains credential, obfuscation, persistence, or remote-execution patterns")
            result.indicators.append(Indicator(
                category=ThreatCategory.PRIVILEGE_ESCALATION,
                name="Skill Intent-Capability Mismatch",
                description="Skill metadata describes a passive task while requesting privileged tools or performing high-risk operations.",
                evidence=evidence,
                severity=0.75 if has_dangerous_ops else 0.55,
                offset=0,
                length=min(len(str(fm.get("description", ""))), 256),
            ))

        return {
            "overprivileged_tool_count": len(overprivileged_tools),
            "intent_mismatch_score": mismatch_score,
        }
