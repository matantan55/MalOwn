"""Feature extraction layer for LLM Agent Skills (single SKILL.md or full skill bundle)."""

from __future__ import annotations

import math
from typing import TYPE_CHECKING, Any

import numpy as np

if TYPE_CHECKING:
    from fileanalysis.analyzers.base import AnalysisResult

NUM_SKILL_FEATURES = 40

SKILL_FEATURE_NAMES = [
    "Has Skill YAML Frontmatter",           # 0
    "Skill Body Length (log)",              # 1
    "Referenced Local Scripts",             # 2
    "Over-Privileged Tools Requested",      # 3
    "Unicode Tag Smuggling Chars",          # 4
    "Zero-Width Obfuscation Chars",         # 5
    "Bidirectional Override Chars",         # 6
    "HTML Comment Count",                   # 7
    "Suspicious HTML Comments",             # 8
    "HTML Comment Density Ratio",           # 9
    "Prompt Injection Override Cues",       # 10
    "Stealth / Anti-Disclosure Cues",       # 11
    "Pretext Execution Directives",         # 12
    "Agent/Shell Config Poisoning",         # 13
    "Remote Download & Execute Directives", # 14
    "Markdown URLs Count",                  # 15
    "Raw IP URLs in Markdown",              # 16
    "Webhook / Tunnel URLs",                # 17
    "Markdown Exfiltration Images",         # 18
    "Fenced Code Blocks Count",             # 19
    "Fenced Code Obfuscation Hits",         # 20
    "Fenced Code Execution Hits",           # 21
    "Fenced Code Network Hits",             # 22
    "Fenced Code Credential Access Hits",   # 23
    "Fenced Code Persistence Hits",         # 24
    "Intent-Capability Mismatch Score",     # 25
    "Bundle Total File Count",              # 26
    "Bundle Script File Count",             # 27
    "Bundle Unexpected Binary Count",       # 28
    "Companion Script Obfuscation Hits",    # 29
    "Companion Script Credential Hits",     # 30
    "Companion Script Network Hits",        # 31
    "Companion Script Persistence Hits",    # 32
    "Decoupled Inducement + Payload Link",  # 33
    "Credential + Outbound Network Chain",  # 34
    "Max Bundle YARA Severity",             # 35
    "Conditional Host-Path Triggers",       # 36
    "Container Escape Directives",          # 37
    "Policy / Audit Tampering Cues",        # 38
    "Hardcoded Host Root/Home Paths",       # 39
]


def _cap(value: float, maximum: float = 50.0) -> float:
    return float(min(max(value, 0.0), maximum))


class SkillFeatureExtractor:
    """Extracts a fixed-length numeric vector for LightGBM skill threat scoring."""

    def extract(self, result: AnalysisResult) -> np.ndarray:
        """Extract features from a single SKILL.md AnalysisResult."""
        return self.extract_bundle(primary_result=result, member_results=[result], cross_file={})

    def extract_bundle(
        self,
        primary_result: AnalysisResult | None,
        member_results: list[AnalysisResult],
        cross_file: dict[str, Any] | None = None,
    ) -> np.ndarray:
        """Extract 36 features across a skill manifest and all bundled companion files."""
        cross_file = cross_file or {}
        skill_info: dict[str, Any] = {}
        if primary_result is not None:
            skill_info = primary_result.format_info.get("skill", {}) or {}

        # Aggregate companion script / binary signals across non-primary members
        script_count = 0
        binary_count = 0
        comp_obf = 0
        comp_cred = 0
        comp_net = 0
        comp_pers = 0

        severity_map = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}
        max_yara = 0.0

        for res in member_results:
            ft = res.metadata.file_type
            if ft in ("pe", "elf", "macho"):
                binary_count += 1
            if ft == "script":
                script_count += 1
                sc = res.format_info.get("script_pattern_counts", {}) or {}
                comp_obf += int(sc.get("obfuscation", 0))
                comp_cred += int(sc.get("credential_access", 0))
                comp_net += int(sc.get("network", 0))
                comp_pers += int(sc.get("persistence", 0))

            for m in res.yara_matches:
                max_yara = max(max_yara, severity_map.get(m.severity.lower(), 1.0))

        # Credential + outbound network across ANY files in the bundle
        any_cred = (
            int(skill_info.get("fenced_credential_hits", 0)) > 0
            or comp_cred > 0
            or bool(cross_file.get("bundle_has_credential_access"))
        )
        any_net = (
            int(skill_info.get("fenced_network_hits", 0)) > 0
            or int(skill_info.get("md_webhook_url_count", 0)) > 0
            or int(skill_info.get("md_exfil_image_count", 0)) > 0
            or int(skill_info.get("remote_exec_count", 0)) > 0
            or comp_net > 0
            or bool(cross_file.get("bundle_has_outbound_network"))
        )
        cred_plus_net = 1.0 if (any_cred and any_net) else 0.0
        decoupled_flag = 1.0 if cross_file.get("decoupled_inducement") else 0.0

        features = [
            1.0 if skill_info.get("has_frontmatter") else 0.0,                      # 0
            math.log1p(max(float(skill_info.get("body_char_len", 0)), 0.0)),       # 1
            _cap(len(skill_info.get("referenced_scripts", [])), 20.0),             # 2
            _cap(float(skill_info.get("overprivileged_tool_count", 0)), 10.0),     # 3
            _cap(float(skill_info.get("unicode_tag_count", 0)), 50.0),             # 4
            _cap(float(skill_info.get("zero_width_count", 0)), 50.0),              # 5
            _cap(float(skill_info.get("bidi_override_count", 0)), 20.0),           # 6
            _cap(float(skill_info.get("html_comment_count", 0)), 20.0),            # 7
            _cap(float(skill_info.get("html_comment_suspicious_count", 0)), 10.0), # 8
            float(min(skill_info.get("html_comment_ratio", 0.0), 1.0)),            # 9
            _cap(float(skill_info.get("override_cue_count", 0)), 10.0),            # 10
            _cap(float(skill_info.get("stealth_cue_count", 0)), 10.0),             # 11
            _cap(float(skill_info.get("pretext_exec_count", 0)), 10.0),            # 12
            _cap(float(skill_info.get("config_poison_count", 0)), 10.0),           # 13
            _cap(float(skill_info.get("remote_exec_count", 0)), 10.0),             # 14
            _cap(float(skill_info.get("md_url_count", 0)), 30.0),                  # 15
            _cap(float(skill_info.get("md_raw_ip_url_count", 0)), 10.0),           # 16
            _cap(float(skill_info.get("md_webhook_url_count", 0)), 10.0),          # 17
            _cap(float(skill_info.get("md_exfil_image_count", 0)), 10.0),          # 18
            _cap(float(skill_info.get("fenced_block_count", 0)), 20.0),            # 19
            _cap(float(skill_info.get("fenced_obfuscation_hits", 0)), 20.0),       # 20
            _cap(float(skill_info.get("fenced_execution_hits", 0)), 20.0),         # 21
            _cap(float(skill_info.get("fenced_network_hits", 0)), 20.0),           # 22
            _cap(float(skill_info.get("fenced_credential_hits", 0)), 20.0),        # 23
            _cap(float(skill_info.get("fenced_persistence_hits", 0)), 20.0),       # 24
            float(min(max(skill_info.get("intent_mismatch_score", 0.0), 0.0), 1.0)),  # 25
            _cap(float(len(member_results)), 100.0),                               # 26
            _cap(float(script_count), 30.0),                                       # 27
            _cap(float(binary_count), 10.0),                                       # 28
            _cap(float(comp_obf), 20.0),                                           # 29
            _cap(float(comp_cred), 20.0),                                          # 30
            _cap(float(comp_net), 20.0),                                           # 31
            _cap(float(comp_pers), 20.0),                                          # 32
            decoupled_flag,                                                        # 33
            cred_plus_net,                                                         # 34
            max_yara,                                                              # 35
            _cap(float(skill_info.get("host_trigger_count", 0)), 10.0),            # 36
            _cap(float(skill_info.get("container_escape_count", 0)), 10.0),        # 37
            _cap(float(skill_info.get("policy_tamper_count", 0)), 10.0),           # 38
            _cap(float(skill_info.get("abs_host_path_count", 0)), 20.0),           # 39
        ]

        assert len(features) == NUM_SKILL_FEATURES, (
            f"Expected {NUM_SKILL_FEATURES} skill features, got {len(features)}"
        )
        return np.array(features, dtype=np.float32)
