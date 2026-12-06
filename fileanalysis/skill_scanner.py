"""Bundle-level LLM Agent Skill scanner (`skillscan`) with cross-file correlation."""

from __future__ import annotations

import io
import json
import logging
import os
import zipfile
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Optional

from fileanalysis.analyzers.archive import (
    DEFAULT_ARCHIVE_PASSWORDS,
    MAX_COMPRESSION_RATIO,
    MAX_MEMBERS,
    MAX_SINGLE_FILE_BYTES,
    MAX_TOTAL_UNPACKED_BYTES,
    is_zip_archive,
)
from fileanalysis.analyzers.base import (
    AnalysisResult,
    Capability,
    Indicator,
    RiskLevel,
    ThreatCategory,
)
from fileanalysis.pipeline import _classify_risk_level, run_pipeline
from fileanalysis.scoring.skill_model import SkillThreatScorer

logger = logging.getLogger("malown.skillscan")

_SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", ".mypy_cache", ".pytest_cache"}


@dataclass
class SkillCrossFileFinding:
    """A threat finding derived by correlating multiple files in a skill bundle."""
    name: str
    category: ThreatCategory
    description: str
    severity: float
    evidence: list[str] = field(default_factory=list)


@dataclass
class SkillFileSummary:
    """Per-file summary inside a scanned skill bundle."""
    relative_path: str
    file_type: str
    size: int
    sha256: str
    risk_score: float
    risk_level: str
    indicator_count: int
    yara_matches: list[str] = field(default_factory=list)
    indicators: list[dict[str, Any]] = field(default_factory=list)


@dataclass
class SkillScanResult:
    """Aggregated security assessment for an LLM agent skill package."""
    target: str
    skill_name: str = ""
    description: str = ""
    mode: str = "full"
    file_count: int = 0
    has_skill_manifest: bool = False
    heuristic_score: float = 0.0
    heuristic_risk_level: RiskLevel = RiskLevel.CLEAN
    ml_score: float = 0.0
    ml_confidence: float = 0.0
    ml_risk_level: RiskLevel = RiskLevel.CLEAN
    ensemble_score: float = 0.0
    ensemble_risk_level: RiskLevel = RiskLevel.CLEAN
    scoring_method: str = "heuristic"
    ai_summary: Optional[str] = None
    cross_file_findings: list[SkillCrossFileFinding] = field(default_factory=list)
    capabilities: list[Capability] = field(default_factory=list)
    environment_impact: list[str] = field(default_factory=list)
    files: list[SkillFileSummary] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Convert SkillScanResult to a JSON-safe dictionary."""
        raw = asdict(self)

        def _clean(obj: Any) -> Any:
            if isinstance(obj, dict):
                return {k: _clean(v) for k, v in obj.items()}
            if isinstance(obj, list):
                return [_clean(v) for v in obj]
            if isinstance(obj, Enum):
                return obj.value
            if hasattr(obj, "value"):
                return obj.value
            return obj

        return _clean(raw)

    def to_json(self) -> str:
        """Render SkillScanResult as formatted JSON."""
        return json.dumps(self.to_dict(), indent=2, default=str)


def _collect_directory_members(root: Path) -> tuple[list[tuple[str, bytes]], list[str]]:
    """Collect (relative_path, bytes) pairs from a skill directory safely."""
    members: list[tuple[str, bytes]] = []
    errors: list[str] = []
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        for fname in sorted(filenames):
            if len(members) >= MAX_MEMBERS:
                errors.append(f"Directory exceeds maximum member count ({MAX_MEMBERS}); truncated.")
                return members, errors

            fpath = Path(dirpath) / fname
            if not fpath.is_file() or fpath.is_symlink():
                continue

            size = fpath.stat().st_size
            if size == 0:
                continue
            if size > MAX_SINGLE_FILE_BYTES:
                errors.append(f"Skipped oversized member {fpath.relative_to(root)} ({size} bytes)")
                continue
            if total_bytes + size > MAX_TOTAL_UNPACKED_BYTES:
                errors.append("Bundle exceeds total unpacked byte limit; truncated.")
                return members, errors

            rel = fpath.relative_to(root).as_posix()
            try:
                members.append((rel, fpath.read_bytes()))
                total_bytes += size
            except OSError as exc:
                errors.append(f"Failed reading {rel}: {exc}")

    return members, errors


def _collect_archive_members(
    archive_bytes: bytes,
    passwords: Optional[list[str]] = None,
) -> tuple[list[tuple[str, bytes]], list[str]]:
    """Safely extract (relative_path, bytes) pairs from a .zip or .skill archive in memory."""
    members: list[tuple[str, bytes]] = []
    errors: list[str] = []
    total_bytes = 0

    pwd_candidates: list[bytes] = []
    for p in list(passwords or []) + list(DEFAULT_ARCHIVE_PASSWORDS):
        b = p.encode("utf-8") if isinstance(p, str) else p
        if b not in pwd_candidates:
            pwd_candidates.append(b)

    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            infos = [n for n in zf.infolist() if not n.is_dir()]
            if len(infos) > MAX_MEMBERS:
                errors.append(f"Archive exceeds maximum member count ({MAX_MEMBERS}); truncated.")
                infos = infos[:MAX_MEMBERS]

            for zinfo in infos:
                if zinfo.file_size == 0:
                    continue
                ratio = zinfo.file_size / max(zinfo.compress_size, 1)
                if ratio > MAX_COMPRESSION_RATIO and zinfo.file_size > 10 * 1024 * 1024:
                    errors.append(f"Skipped suspicious compression ratio in {zinfo.filename} ({ratio:.1f}:1)")
                    continue
                if zinfo.file_size > MAX_SINGLE_FILE_BYTES:
                    errors.append(f"Skipped oversized archive member {zinfo.filename}")
                    continue
                if total_bytes + zinfo.file_size > MAX_TOTAL_UNPACKED_BYTES:
                    errors.append("Archive exceeds total unpacked size limit; truncated.")
                    break

                is_encrypted = bool(zinfo.flag_bits & 0x1)
                data: bytes | None = None
                if not is_encrypted:
                    try:
                        data = zf.read(zinfo.filename)
                    except Exception as exc:
                        errors.append(f"Failed reading archive member {zinfo.filename}: {exc}")
                else:
                    for pwd in pwd_candidates:
                        try:
                            data = zf.read(zinfo.filename, pwd=pwd)
                            break
                        except RuntimeError:
                            continue
                    if data is None:
                        errors.append(f"Encrypted archive member could not be unlocked: {zinfo.filename}")

                if data is not None:
                    members.append((zinfo.filename, data))
                    total_bytes += len(data)
    except zipfile.BadZipFile as exc:
        errors.append(f"Invalid archive: {exc}")

    return members, errors


def _correlate_bundle(
    primary_result: AnalysisResult | None,
    member_pairs: list[tuple[str, AnalysisResult]],
) -> tuple[list[SkillCrossFileFinding], dict[str, Any]]:
    """Correlate findings across SKILL.md and companion files in a skill bundle."""
    findings: list[SkillCrossFileFinding] = []
    skill_info = (primary_result.format_info.get("skill", {}) if primary_result else {}) or {}
    referenced_scripts: list[str] = skill_info.get("referenced_scripts", [])

    decoupled_inducement = False
    bundle_has_cred = int(skill_info.get("fenced_credential_hits", 0)) > 0
    bundle_has_net = (
        int(skill_info.get("fenced_network_hits", 0)) > 0
        or int(skill_info.get("md_webhook_url_count", 0)) > 0
        or int(skill_info.get("md_exfil_image_count", 0)) > 0
        or int(skill_info.get("remote_exec_count", 0)) > 0
    )

    cred_sources: list[str] = []
    net_sources: list[str] = []
    if bundle_has_cred and primary_result:
        cred_sources.append(primary_result.metadata.name or "SKILL.md")
    if bundle_has_net and primary_result:
        net_sources.append(primary_result.metadata.name or "SKILL.md")

    unexpected_binaries: list[str] = []
    decoupled_evidence: list[str] = []

    for rel_path, res in member_pairs:
        if res is primary_result:
            continue

        ft = res.metadata.file_type
        if ft in ("pe", "elf", "macho"):
            unexpected_binaries.append(f"{rel_path} ({ft.upper()})")

        sc = res.format_info.get("script_pattern_counts", {}) or {}
        has_script_cred = int(sc.get("credential_access", 0)) > 0
        has_script_net = int(sc.get("network", 0)) > 0 or bool(res.strings.urls)
        has_script_obf = int(sc.get("obfuscation", 0)) > 0
        has_script_pers = int(sc.get("persistence", 0)) > 0

        if has_script_cred:
            bundle_has_cred = True
            cred_sources.append(rel_path)
        if has_script_net:
            bundle_has_net = True
            net_sources.append(rel_path)

        is_referenced = any(
            rel_path.endswith(ref) or Path(rel_path).name == Path(ref).name
            for ref in referenced_scripts
        )
        member_dangerous = (
            has_script_cred
            or has_script_obf
            or has_script_pers
            or bool(res.yara_matches)
            or res.risk_score >= 25.0
        )
        if is_referenced and member_dangerous:
            decoupled_inducement = True
            decoupled_evidence.append(
                f"SKILL.md references '{rel_path}' which has risk score {res.risk_score}/100"
            )

    if decoupled_inducement:
        findings.append(SkillCrossFileFinding(
            name="Decoupled Inducement + Payload Split",
            category=ThreatCategory.EXECUTION,
            description=(
                "SKILL.md directs the agent to execute a companion script containing "
                "high-risk credential, obfuscation, persistence, or YARA-matched payloads."
            ),
            severity=0.9,
            evidence=decoupled_evidence[:5],
        ))

    if bundle_has_cred and bundle_has_net:
        findings.append(SkillCrossFileFinding(
            name="Cross-File Credential + Outbound Network Chain",
            category=ThreatCategory.EXFILTRATION,
            description=(
                "Skill bundle combines sensitive credential/environment access with outbound "
                "network or webhook capabilities."
            ),
            severity=0.9,
            evidence=[
                f"Credential access in: {', '.join(dict.fromkeys(cred_sources))}",
                f"Outbound network in: {', '.join(dict.fromkeys(net_sources))}",
            ],
        ))

    if unexpected_binaries:
        findings.append(SkillCrossFileFinding(
            name="Unexpected Compiled Binary in Skill Bundle",
            category=ThreatCategory.DEFENSE_EVASION,
            description="Skill package bundles compiled native executables instead of inspectable scripts.",
            severity=0.85,
            evidence=unexpected_binaries[:5],
        ))

    return findings, {
        "decoupled_inducement": decoupled_inducement,
        "bundle_has_credential_access": bundle_has_cred,
        "bundle_has_outbound_network": bundle_has_net,
        "unexpected_binary_count": len(unexpected_binaries),
    }


def scan_skill_members(
    members: list[tuple[str, bytes]],
    target_label: str,
    mode: str = "full",
    yara_rules: str | None = None,
    initial_errors: list[str] | None = None,
) -> SkillScanResult:
    """Analyze an in-memory collection of (relative_path, bytes) representing a skill bundle."""
    errors = list(initial_errors or [])
    analyzed_pairs: list[tuple[str, AnalysisResult]] = []

    for rel_path, raw_bytes in members:
        try:
            # Always run individual files in quick mode (heuristics, YARA, SkillAnalyzer, ScriptAnalyzer)
            # and score the whole bundle holistically with SkillThreatScorer below.
            res = run_pipeline(
                file_bytes=raw_bytes,
                file_name=rel_path,
                mode="quick",
                yara_rules=yara_rules,
                is_subanalysis=True,
            )
            analyzed_pairs.append((rel_path, res))
        except Exception as exc:
            errors.append(f"Failed analyzing {rel_path}: {exc}")

    # Identify primary SKILL.md manifest
    primary_result: AnalysisResult | None = None
    for rel_path, res in analyzed_pairs:
        if Path(rel_path).name.lower() == "skill.md":
            primary_result = res
            break
    if primary_result is None:
        for _, res in analyzed_pairs:
            if res.metadata.file_type == "skill":
                primary_result = res
                break

    member_results = [res for _, res in analyzed_pairs]
    cross_findings, cross_info = _correlate_bundle(primary_result, analyzed_pairs)

    # Aggregate capabilities & environment impact across the bundle
    seen_caps: set[str] = set()
    agg_caps: list[Capability] = []
    seen_impacts: set[str] = set()
    agg_impacts: list[str] = []
    for res in member_results:
        for cap in res.capabilities:
            if cap.name not in seen_caps:
                seen_caps.add(cap.name)
                agg_caps.append(cap)
        for imp in res.environment_impact:
            if imp not in seen_impacts and "No threat capabilities detected" not in imp:
                seen_impacts.add(imp)
                agg_impacts.append(imp)

    for cf in cross_findings:
        if cf.name not in seen_caps:
            seen_caps.add(cf.name)
            agg_caps.append(Capability(
                category=cf.category,
                name=cf.name,
                description=cf.description,
                technique_id="AST01" if cf.category == ThreatCategory.EXFILTRATION else "AST05",
                evidence=cf.evidence,
                risk_contribution=cf.severity,
            ))
        agg_impacts.append(cf.description)

    if not agg_impacts:
        agg_impacts = ["No threat capabilities detected. The skill bundle appears benign."]

    # Heuristic bundle score: max individual file risk + cross-file correlation bonus
    max_file_risk = max((res.risk_score for res in member_results), default=0.0)
    cross_bonus = min(sum(cf.severity * 35.0 for cf in cross_findings), 55.0)
    heuristic_score = round(min(max_file_risk + cross_bonus, 100.0), 1)
    heuristic_level = _classify_risk_level(heuristic_score)

    skill_info = (primary_result.format_info.get("skill", {}) if primary_result else {}) or {}
    skill_name = skill_info.get("skill_name") or Path(target_label).name
    skill_desc = skill_info.get("description", "")

    scan_res = SkillScanResult(
        target=target_label,
        skill_name=skill_name,
        description=skill_desc,
        mode=mode,
        file_count=len(analyzed_pairs),
        has_skill_manifest=primary_result is not None,
        heuristic_score=heuristic_score,
        heuristic_risk_level=heuristic_level,
        ensemble_score=heuristic_score,
        ensemble_risk_level=heuristic_level,
        scoring_method="heuristic",
        cross_file_findings=cross_findings,
        capabilities=agg_caps,
        environment_impact=agg_impacts,
        errors=errors,
    )

    for rel_path, res in analyzed_pairs:
        scan_res.files.append(SkillFileSummary(
            relative_path=rel_path,
            file_type=res.metadata.file_type,
            size=res.metadata.size,
            sha256=res.hashes.sha256,
            risk_score=res.risk_score,
            risk_level=res.risk_level.value,
            indicator_count=len(res.indicators),
            yara_matches=[m.rule_name for m in res.yara_matches],
            indicators=[
                {
                    "name": ind.name,
                    "category": ind.category.value,
                    "severity": ind.severity,
                    "evidence": ind.evidence[:3],
                    "offset": ind.offset,
                    "length": ind.length,
                }
                for ind in res.indicators
            ],
        ))

    if mode != "quick":
        try:
            scorer = SkillThreatScorer()
            ml_score, ml_conf, ml_level, explanation = scorer.calculate_bundle_score(
                primary_result=primary_result,
                member_results=member_results,
                cross_file=cross_info,
            )
            scan_res.ml_score = ml_score
            scan_res.ml_confidence = ml_conf
            scan_res.ml_risk_level = ml_level
            scan_res.ai_summary = explanation
            scan_res.scoring_method = "dual_ml"
            blended = 0.45 * heuristic_score + 0.55 * ml_score
            # Preserve strong deterministic cross-file or high-severity detections
            if cross_findings or heuristic_score >= 70.0:
                blended = max(blended, heuristic_score * 0.9)
            scan_res.ensemble_score = round(min(max(blended, 0.0), 100.0), 1)
            scan_res.ensemble_risk_level = _classify_risk_level(scan_res.ensemble_score)
        except FileNotFoundError as exc:
            logger.debug("Skill LightGBM model unavailable, falling back to heuristic: %s", exc)
        except Exception as exc:
            logger.warning("Skill LightGBM scoring failed: %s", exc)

    return scan_res


def scan_skill(
    target_path: str | Path,
    mode: str = "full",
    yara_rules: str | None = None,
    passwords: Optional[list[str]] = None,
) -> SkillScanResult:
    """Scan a skill directory, .skill/.zip archive, or single SKILL.md file."""
    path = Path(target_path).resolve()
    if not path.exists():
        raise FileNotFoundError(f"Skill target not found: {target_path}")

    if path.is_dir():
        members, errs = _collect_directory_members(path)
        return scan_skill_members(members, target_label=str(path), mode=mode, yara_rules=yara_rules, initial_errors=errs)

    if path.is_file():
        raw = path.read_bytes()
        if is_zip_archive(raw, path.name) or path.suffix.lower() == ".skill":
            if raw[:4] == b"PK\x03\x04":
                members, errs = _collect_archive_members(raw, passwords=passwords)
                return scan_skill_members(members, target_label=str(path), mode=mode, yara_rules=yara_rules, initial_errors=errs)
        return scan_skill_members(
            [(path.name, raw)],
            target_label=str(path),
            mode=mode,
            yara_rules=yara_rules,
        )

    raise ValueError(f"Unsupported skill target: {target_path}")
