#!/usr/bin/env python3
import click, json
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.syntax import Syntax

console = Console()

@click.group()
def cli():
    """Adversarial Shell Guard: LLM-vs-LLM Security for Bash Scripts"""
    pass

@cli.command()
@click.argument('requirement')
@click.option('--output', '-o', default=None)
@click.option('--report', '-r', default=None)
@click.option('--max-iterations', '-m', default=10)
@click.option('--threshold', '-t', default=90)
def run(requirement, output, report, max_iterations, threshold):
    """Generate and secure a bash script."""
    from src.orchestrator.loop_controller import AdversarialLoopController
    from src.utils import config
    config.MAX_ITERATIONS = max_iterations
    config.SECURITY_THRESHOLD = threshold

    console.print(Panel(f"[bold blue]Adversarial Shell Guard[/bold blue]\n{requirement}", title="Starting"))
    controller = AdversarialLoopController()
    result = controller.run(requirement)
    _show(result)
    if output:
        with open(output, 'w') as f: f.write(result.secure_script)
        console.print(f"Script saved to {output}")
    if report:
        with open(report, 'w') as f:
            json.dump({"requirement": result.requirement, "score": result.final_score,
                "iterations": result.total_iterations, "converged": result.converged}, f, indent=2)

@cli.command()
@click.argument('script_file')
@click.option('--output', '-o', default=None)
def harden(script_file, output):
    """Harden an existing bash script."""
    from src.orchestrator.loop_controller import AdversarialLoopController
    with open(script_file) as f: original = f.read()
    controller = AdversarialLoopController()
    result = controller.run(f"Harden this script:\n```bash\n{original}\n```")
    _show(result)
    if output:
        with open(output, 'w') as f: f.write(result.secure_script)

@cli.command()
@click.argument('script_file')
def scan(script_file):
    """Quick static scan (no LLM)."""
    from src.security.policy_engine import SecurityPolicyEngine
    with open(script_file) as f: script = f.read()
    report = SecurityPolicyEngine().analyze(script)
    console.print(f"\n[bold]Score: {report.score}/100[/bold]")
    if report.issues:
        table = Table(title="Issues")
        table.add_column("Line"); table.add_column("Severity"); table.add_column("Description")
        for i in sorted(report.issues, key=lambda x: x.line):
            table.add_row(str(i.line), i.severity, i.description)
        console.print(table)

def _show(result):
    status = "[green]CONVERGED" if result.converged else "[yellow]MAX ITERATIONS"
    console.print(f"\n[bold]{status}[/bold] | Score: {result.final_score}/100 | Iterations: {result.total_iterations}")
    console.print(f"Reason: {result.convergence_reason}")
    table = Table(title="History")
    table.add_column("#"); table.add_column("Score"); table.add_column("Exploit"); table.add_column("Type")
    for i in result.iterations:
        e = "YES" if i.exploit_succeeded else ("Found" if i.exploit_found else "None")
        table.add_row(str(i.iteration), f"{i.static_score:.0f}", e, i.vulnerability_type or "-")
    console.print(table)
    console.print(Panel(Syntax(result.secure_script, "bash", theme="monokai"), title="Secure Script"))

if __name__ == '__main__':
    cli()
