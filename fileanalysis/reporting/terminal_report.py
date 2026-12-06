"""Renders analysis results to console using Rich library."""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from fileanalysis.analyzers.base import AnalysisResult, RiskLevel


class TerminalReporter:
    """Beautiful CLI terminal reports."""

    def __init__(self):
        self.console = Console()

    def render(self, result: AnalysisResult) -> None:
        """Render results to terminal."""

        # Header Panel
        self.console.print()
        header_text = Text(" FileAnalysis — Malware Threat Report", style="bold cyan")
        self.console.print(Panel(header_text, border_style="cyan", expand=False))

        # Basic Metadata
        m = result.metadata
        self.console.print(f"[bold] File:[/] {m.name}")
        self.console.print(f"[bold] Type:[/] {m.magic_description}")
        self.console.print(f"[bold] Size:[/] {m.size_human} ({m.size:,} bytes)")
        self.console.print(f"[bold] Perms:[/] {m.permissions}")
        self.console.print()

        # Risk Score Panel — show both heuristic and NN scores
        e_color = self._get_risk_color(result.ensemble_risk_level)
        badge = f"[bold {e_color}] Best Score (Ensemble): {result.ensemble_score}/100 — {result.ensemble_risk_level.value.upper()}[/]\n\n"
        
        h_color = self._get_risk_color(result.risk_level)
        badge += f"[bold {h_color}] Heuristic: {result.risk_score}/100 — {result.risk_level.value.upper()}[/]"

        if result.scoring_method in ["dual", "triple"]:
            nn_color = self._get_risk_color(result.nn_risk_level)
            # Show confidence as certainty in the prediction direction
            if result.nn_score <= 50:
                conf_pct = (1.0 - result.nn_confidence) * 100
                conf_label = "benign"
            else:
                conf_pct = result.nn_confidence * 100
                conf_label = "malicious"
            badge += f"\n[bold {nn_color}] Neural Net: {result.nn_score}/100 — {result.nn_risk_level.value.upper()}[/]"
            badge += f"  [dim]({conf_pct:.1f}% confident {conf_label})[/]"

        if result.scoring_method in ["dual_ml", "triple"]:
            ml_color = self._get_risk_color(result.ml_risk_level)
            if result.ml_score <= 50:
                ml_conf_pct = (1.0 - result.ml_confidence) * 100
                ml_conf_label = "benign"
            else:
                ml_conf_pct = result.ml_confidence * 100
                ml_conf_label = "malicious"
            badge += f"\n[bold {ml_color}] LightGBM: {result.ml_score}/100 — {result.ml_risk_level.value.upper()}[/]"
            badge += f"  [dim]({ml_conf_pct:.1f}% confident {ml_conf_label})[/]"

        self.console.print(Panel(badge, border_style=h_color, expand=False))
        self.console.print()

        # AI Insights Panel
        if result.ai_summary:
            ai_text = Text(result.ai_summary, style="italic")
            self.console.print(Panel(ai_text, title=" AI Executive Insights", border_style="magenta", expand=False))
            self.console.print()

        # Hashes Table
        hash_table = Table(title=" File Hashes", show_header=True, header_style="bold green")
        hash_table.add_column("Type", style="dim", width=12)
        hash_table.add_column("Value", style="cyan")
        hash_table.add_row("MD5", result.hashes.md5)
        hash_table.add_row("SHA-1", result.hashes.sha1)
        hash_table.add_row("SHA-256", result.hashes.sha256)
        if result.hashes.ssdeep:
            hash_table.add_row("ssdeep", result.hashes.ssdeep)
        if result.hashes.imphash and result.hashes.imphash != "N/A":
            hash_table.add_row("imphash", result.hashes.imphash)
        self.console.print(hash_table)
        self.console.print()

        # Entropy Section
        self.console.print(f"[bold] File Entropy:[/] {result.entropy.overall}/8.0")
        if result.entropy.is_packed:
            self.console.print("[bold red] File is highly likely packed or encrypted.[/]")
        self.console.print()

        # Capabilities (MITRE Mapping)
        if result.capabilities:
            self.console.print("[bold underline yellow] Threat Capabilities[/]")
            for cap in result.capabilities:
                self.console.print(f"  • [bold red]{cap.name}[/] ({cap.technique_id}) — {cap.description}")
                for ev in cap.evidence:
                    self.console.print(f"    [dim]↳ {ev}[/]")
            self.console.print()

        # Environmental Impact
        self.console.print("[bold underline yellow] Environment Impact[/]")
        for i, impact in enumerate(result.environment_impact, 1):
            self.console.print(f"  {i}. {impact}")
        self.console.print()

        # Yara Matches
        if result.yara_matches:
            yara_table = Table(title=" YARA Matches", show_header=True, header_style="bold red")
            yara_table.add_column("Rule Name", style="bold red")
            yara_table.add_column("Description", style="dim")
            yara_table.add_column("Severity", style="yellow")
            for match in result.yara_matches:
                yara_table.add_row(match.rule_name, match.description, match.severity)
            self.console.print(yara_table)
            self.console.print()


        # Authenticode Signature Check (Windows PE)
        if result.signature_info and result.signature_info.has_signature:
            sig = result.signature_info
            status_text = "[bold green]INTACT / VALID[/]" if sig.is_intact else "[bold red]TAMPERED / INVALID[/]"
            self.console.print(f"[bold] Authenticode Signature:[/] {status_text}")
            if sig.signer_name:
                self.console.print(f"  • [bold]Signer:[/] {sig.signer_name}")
            if sig.issuer_name:
                self.console.print(f"  • [bold]Issuer:[/] {sig.issuer_name}")
            self.console.print()

        # UPX Unpacked Section
        if result.is_upx_packed:
            if result.upx_unpacked and result.unpacked_result:
                unp = result.unpacked_result
                self.console.print(f"[bold green]✔ UPX Unpacked in Memory:[/] Payload Score: {unp.get('ensemble_score', 0.0)}/100 ({unp.get('ensemble_risk_level', 'CLEAN')})")
            else:
                self.console.print("[bold yellow]⚠ UPX Packed File:[/] Payload could not be decompressed.")
            self.console.print()

        # Archive Members Section
        if result.archive_members:
            arch_table = Table(title=" Archive Members (In-Memory Analysis)", show_header=True, header_style="bold blue")
            arch_table.add_column("Member", style="cyan")
            arch_table.add_column("Size", style="dim")
            arch_table.add_column("Encrypted", style="yellow")
            arch_table.add_column("Threat Score", style="bold")
            for m in result.archive_members:
                score_str = f"{m.result.get('ensemble_score', 0.0)}/100" if m.result else (m.error or "Error")
                enc_str = f"Yes ({m.password_used or 'pass'})" if m.is_encrypted else "No"
                arch_table.add_row(m.filename, f"{m.size:,} B", enc_str, score_str)
            self.console.print(arch_table)
            self.console.print()

        # Errors list
        if result.errors:
            self.console.print("[bold red] Processing Errors[/]")
            for err in result.errors:
                self.console.print(f"  • {err}")
            self.console.print()

    def render_skill_report(self, scan_result) -> None:
        """Render a SkillScanResult bundle assessment to the terminal."""
        self.console.print()
        header_text = Text(" SkillScan — LLM Agent Skill Threat Report", style="bold cyan")
        self.console.print(Panel(header_text, border_style="cyan", expand=False))

        self.console.print(f"[bold] Skill:[/] {scan_result.skill_name or 'N/A'}")
        self.console.print(f"[bold] Target:[/] {scan_result.target}")
        if scan_result.description:
            self.console.print(f"[bold] Description:[/] {scan_result.description}")
        self.console.print(f"[bold] Files Scanned:[/] {scan_result.file_count}")
        self.console.print()

        e_color = self._get_risk_color(scan_result.ensemble_risk_level)
        h_color = self._get_risk_color(scan_result.heuristic_risk_level)
        badge = (
            f"[bold {e_color}] Ensemble Risk: {scan_result.ensemble_score}/100 — "
            f"{scan_result.ensemble_risk_level.value.upper()}[/]\n\n"
            f"[bold {h_color}] Heuristic: {scan_result.heuristic_score}/100 — "
            f"{scan_result.heuristic_risk_level.value.upper()}[/]"
        )
        if scan_result.scoring_method == "dual_ml":
            ml_color = self._get_risk_color(scan_result.ml_risk_level)
            conf_pct = (
                (1.0 - scan_result.ml_confidence) * 100
                if scan_result.ml_score <= 50
                else scan_result.ml_confidence * 100
            )
            conf_label = "benign" if scan_result.ml_score <= 50 else "malicious"
            badge += (
                f"\n[bold {ml_color}] Skill LightGBM: {scan_result.ml_score}/100 — "
                f"{scan_result.ml_risk_level.value.upper()}[/]  "
                f"[dim]({conf_pct:.1f}% confident {conf_label})[/]"
            )
        self.console.print(Panel(badge, border_style=e_color, expand=False))
        self.console.print()

        if scan_result.ai_summary:
            self.console.print(
                Panel(Text(scan_result.ai_summary, style="italic"), title=" Skill SHAP Insights", border_style="magenta", expand=False)
            )
            self.console.print()

        if scan_result.cross_file_findings:
            self.console.print("[bold underline red] Cross-File Threat Correlations[/]")
            for cf in scan_result.cross_file_findings:
                self.console.print(f"  • [bold red]{cf.name}[/] — {cf.description}")
                for ev in cf.evidence:
                    self.console.print(f"    [dim]↳ {ev}[/]")
            self.console.print()

        if scan_result.capabilities:
            self.console.print("[bold underline yellow] Skill Capabilities[/]")
            for cap in scan_result.capabilities:
                self.console.print(f"  • [bold red]{cap.name}[/] ({cap.technique_id}) — {cap.description}")
                for ev in cap.evidence:
                    self.console.print(f"    [dim]↳ {ev}[/]")
            self.console.print()

        self.console.print("[bold underline yellow] Environment Impact[/]")
        for i, impact in enumerate(scan_result.environment_impact, 1):
            self.console.print(f"  {i}. {impact}")
        self.console.print()

        if scan_result.files:
            file_table = Table(title=" Bundle Files", show_header=True, header_style="bold blue")
            file_table.add_column("Path", style="cyan")
            file_table.add_column("Type", style="dim")
            file_table.add_column("Size", justify="right", style="dim")
            file_table.add_column("Indicators", justify="right", style="yellow")
            file_table.add_column("Risk", style="bold")
            for f in scan_result.files:
                file_table.add_row(
                    f.relative_path,
                    f.file_type,
                    f"{f.size:,} B",
                    str(f.indicator_count),
                    f"{f.risk_score}/100 ({f.risk_level.upper()})",
                )
            self.console.print(file_table)
            self.console.print()

        if scan_result.errors:
            self.console.print("[bold red] Processing Errors[/]")
            for err in scan_result.errors:
                self.console.print(f"  • {err}")
            self.console.print()

    def _get_risk_color(self, level: RiskLevel) -> str:
        mapping = {
            RiskLevel.CLEAN: "green",
            RiskLevel.LOW: "blue",
            RiskLevel.MODERATE: "yellow",
            RiskLevel.HIGH: "orange3",
            RiskLevel.CRITICAL: "red",
        }
        return mapping.get(level, "white")


