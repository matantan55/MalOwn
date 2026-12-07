"""Main CLI entry point for the FileAnalysis tool."""

from __future__ import annotations

import os
import sys
from pathlib import Path

# Prevent OpenMP segmentation fault on macOS when LightGBM and PyTorch run in same process
os.environ["KMP_DUPLICATE_LIB_OK"] = "TRUE"
os.environ["OMP_NUM_THREADS"] = "1"

import click
import pyfiglet
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, TaskProgressColumn
from rich.prompt import Prompt
from rich.panel import Panel
from rich.table import Table
from rich.align import Align
from rich.text import Text

from prompt_toolkit import PromptSession
from prompt_toolkit.key_binding import KeyBindings

from fileanalysis.analyzers.base import RiskLevel
from fileanalysis.loader import load_file
from fileanalysis.reporting.json_report import JsonReporter
from fileanalysis.reporting.terminal_report import TerminalReporter
from fileanalysis.pipeline import run_pipeline
from fileanalysis.skill_scanner import scan_skill
from fileanalysis.research.hex_viewer import HexViewer

console = Console(stderr=True)

def run_analysis(
    file_path: str,
    json_format: bool,
    yara_rules: str | None,
    quick: bool = False,
    passwords: list[str] | None = None,
) -> None:
    """Run scanning analysis (full or quick mode)."""
    show_progress = not json_format
    mode = "quick" if quick else "full"

    if show_progress:
        mode_desc = "quick (static heuristics & YARA)" if quick else "full (heuristics, ML & neural net)"
        console.print(f"[bold cyan]Starting file analysis [{mode_desc}]...[/]", justify="center")

    with Progress(
        SpinnerColumn("dots"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=30),
        TaskProgressColumn(),
        console=console,
        disable=not show_progress,
    ) as progress:
        t_pipeline = progress.add_task("🔬 Running analysis pipeline…", total=1)
        result = run_pipeline(file_path, yara_rules=yara_rules, mode=mode, passwords=passwords)
        progress.advance(t_pipeline)

    # Render report
    if json_format:
        json_data = JsonReporter().render(result)
        click.echo(json_data)
    else:
        reporter = TerminalReporter()
        reporter.render(result)


def run_skill_analysis(
    target_path: str,
    json_format: bool,
    yara_rules: str | None,
    quick: bool = False,
    passwords: list[str] | None = None,
) -> None:
    """Run LLM Agent Skill bundle analysis (full or quick mode)."""
    show_progress = not json_format
    mode = "quick" if quick else "full"

    if show_progress:
        mode_desc = "quick (static skill heuristics & YARA)" if quick else "full (skill heuristics, YARA & LightGBM)"
        console.print(f"[bold cyan]Starting SkillScan [{mode_desc}]...[/]", justify="center")

    with Progress(
        SpinnerColumn("dots"),
        TextColumn("[bold cyan]{task.description}"),
        BarColumn(bar_width=30),
        TaskProgressColumn(),
        console=console,
        disable=not show_progress,
    ) as progress:
        t_scan = progress.add_task("🔍 Scanning LLM agent skill bundle…", total=1)
        scan_result = scan_skill(target_path, mode=mode, yara_rules=yara_rules, passwords=passwords)
        progress.advance(t_scan)

    if json_format:
        click.echo(scan_result.to_json())
    else:
        TerminalReporter().render_skill_report(scan_result)


def interactive_menu():
    """Run an interactive CLI menu."""
    menu_console = Console()
    loaded_files = []
    error_msg = None
    
    kb = KeyBindings()
    
    @kb.add("up")
    def _(event):
        b = event.app.current_buffer
        if b.text in ["1", "2", "3", "4", "5"]:
            val = int(b.text)
            b.text = str(max(1, val - 1))
            b.cursor_position = len(b.text)
        elif not b.text:
            b.text = "5"
            b.cursor_position = len(b.text)
            
    @kb.add("down")
    def _(event):
        b = event.app.current_buffer
        if b.text in ["1", "2", "3", "4", "5"]:
            val = int(b.text)
            b.text = str(min(5, val + 1))
            b.cursor_position = len(b.text)
        elif not b.text:
            b.text = "1"
            b.cursor_position = len(b.text)
            
    session = PromptSession(key_bindings=kb)
    
    running = True
    while running:
        # Clear screen for menu loop
        menu_console.clear()
        
        # Print Banner
        ascii_text = pyfiglet.figlet_format("MalOwn", font="block")
        menu_console.print(Align.center(Text(ascii_text, style="bold red")))
        
        if error_msg:
            menu_console.print(f"[bold red]{error_msg}[/]", justify="center")
            error_msg = None

        
        if loaded_files:
            file_table = Table(title="[bold blue]Loaded Files[/]", show_header=True, header_style="bold magenta", expand=True)
            file_table.add_column("Index", justify="right", style="cyan", no_wrap=True)
            file_table.add_column("Path", style="white")
            
            for idx, f in enumerate(loaded_files):
                file_table.add_row(str(idx + 1), f)
            menu_console.print(file_table)
            menu_console.print()
        else:
            menu_console.print("[dim italic]No files currently loaded.[/]\n", justify="center")
        
        # Build Table
        menu_table = Table(show_header=False, box=None, padding=(0, 2))
        menu_table.add_column("Key", style="bold green", justify="right")
        menu_table.add_column("Action", style="bold white")
        menu_table.add_column("Description", style="dim")
        
        menu_table.add_row("1.", "Standard File Analysis", "Run the full scanning pipeline with ML scoring, capabilities mapping, and YARA")
        menu_table.add_row("2.", "Interactive Binary Research", "Open the hex viewer with disassembled code and threat annotations")
        menu_table.add_row("3.", "SkillScan (LLM Agent Skill)", "Audit a skill folder, .skill/.zip archive, or SKILL.md for prompt injection & exfiltration")
        menu_table.add_row("4.", "Clear Files", "Remove all loaded files from the workspace")
        menu_table.add_row("5.", "Quit", "Exit the application")
        
        # Build Panel
        menu_panel = Panel(
            menu_table,
            title="[bold cyan]Interactive Console[/]",
            border_style="cyan",
            expand=False,
            padding=(1, 2)
        )
        
        menu_console.print(menu_panel, justify="center")

        # Allow any input; choices parameter restricts it, so we don't use it.
        menu_console.print("\n[bold yellow]Select an option (Up/Down) or paste a file/skill folder path to load[/]")
        try:
            raw_choice = session.prompt("> ").strip()
            choice = raw_choice.lower()
        except (EOFError, KeyboardInterrupt):
            menu_console.print("[bold cyan]Exiting...[/]")
            running = False

        if not running:
            pass
        elif choice in ["5", "q", "quit"]:
            menu_console.print("[bold cyan]Exiting...[/]")
            running = False
            
        elif choice == "4":
            loaded_files.clear()
            
        elif choice in ["1", "2", "3"]:
            if loaded_files:
                selected_file = loaded_files[0]
                if len(loaded_files) > 1:
                    file_idx = Prompt.ask(
                        "\n[bold yellow]Select a target by index[/]",
                        choices=[str(i+1) for i in range(len(loaded_files))]
                    )
                    selected_file = loaded_files[int(file_idx)-1]
                    
                if choice == "1":
                    if os.path.isdir(selected_file) or Path(selected_file).suffix.lower() == ".skill":
                        run_skill_analysis(selected_file, json_format=False, yara_rules=None)
                    else:
                        run_analysis(selected_file, json_format=False, yara_rules=None)
                    Prompt.ask("\n[bold dim]Press Enter to return to the main menu...[/]")
                elif choice == "2":
                    if os.path.isdir(selected_file):
                        error_msg = "Binary Research requires a binary file, not a directory."
                    else:
                        viewer = HexViewer(selected_file)
                        viewer.run()
                elif choice == "3":
                    run_skill_analysis(selected_file, json_format=False, yara_rules=None)
                    Prompt.ask("\n[bold dim]Press Enter to return to the main menu...[/]")
            else:
                error_msg = "No files loaded! Please paste a file or skill directory path first."
                
        else:
            # Not a recognized option number; try to load it as a file or skill directory path
            file_path = os.path.expanduser(raw_choice.strip("'\""))
            if not os.path.exists(file_path):
                error_msg = f"Invalid option or path not found: {file_path}"
            elif not (os.path.isfile(file_path) or os.path.isdir(file_path)):
                error_msg = f"Not a file or directory: {file_path}"
            else:
                if file_path not in loaded_files:
                    loaded_files.append(file_path)


@click.command()
@click.argument("file_path", required=False, type=click.Path(exists=True, dir_okay=True))
@click.option("--json", "json_format", is_flag=True, help="Output results in JSON format.")
@click.option("--quick", is_flag=True, help="Run in quick mode (skips MalConv, LightGBM, and SHAP; runs heuristics, hashes, entropy, strings, headers, and YARA).")
@click.option("--research", is_flag=True, help="Open interactive hex viewer with binary annotations.")
@click.option("--skillscan", is_flag=True, help="Scan target as an LLM agent skill (directory, .skill archive, or SKILL.md).")
@click.option("--yara-rules", type=click.Path(file_okay=False), help="Custom directory containing YARA rules (.yar/.yara).")
@click.option("-p", "--password", "passwords", multiple=True, help="Password for encrypted archive members (can be specified multiple times).")
def cli(
    file_path: str | None,
    json_format: bool,
    quick: bool,
    research: bool,
    skillscan: bool,
    yara_rules: str | None,
    passwords: tuple[str, ...],
) -> None:
    """Analyze a file or LLM agent skill for malicious indicators, capabilities, and threat impact."""
    if not file_path:
        # Interactive mode
        interactive_menu()
    else:
        # One-shot CLI mode
        if research:
            viewer = HexViewer(file_path)
            viewer.run()
        elif skillscan or os.path.isdir(file_path) or Path(file_path).suffix.lower() == ".skill":
            run_skill_analysis(
                file_path,
                json_format,
                yara_rules,
                quick=quick,
                passwords=list(passwords) if passwords else None,
            )
        else:
            run_analysis(
                file_path,
                json_format,
                yara_rules,
                quick=quick,
                passwords=list(passwords) if passwords else None,
            )


@click.command()
@click.argument("target_path", type=click.Path(exists=True, dir_okay=True))
@click.option("--json", "json_format", is_flag=True, help="Output results in JSON format.")
@click.option("--quick", is_flag=True, help="Run in quick mode (static heuristics and YARA only).")
@click.option("--yara-rules", type=click.Path(file_okay=False), help="Custom directory containing YARA rules (.yar/.yara).")
@click.option("-p", "--password", "passwords", multiple=True, help="Password for encrypted archive members.")
def skillscan_cli(
    target_path: str,
    json_format: bool,
    quick: bool,
    yara_rules: str | None,
    passwords: tuple[str, ...],
) -> None:
    """Scan an LLM agent skill directory, .skill/.zip archive, or SKILL.md manifest."""
    run_skill_analysis(
        target_path,
        json_format,
        yara_rules,
        quick=quick,
        passwords=list(passwords) if passwords else None,
    )

if __name__ == "__main__":
    cli()
